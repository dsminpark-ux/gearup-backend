import './env.js'
import cors from 'cors'
import express, { type NextFunction, type Request, type Response } from 'express'
import { z } from 'zod'
import { authenticate, hashPassword, signToken, verifyPassword, type AuthUser } from './auth.js'
import { pool } from './db.js'

const app = express()
const imageSchema = z.string().max(3_000_000).refine(
  value => /^https?:\/\/\S+$/i.test(value) || /^data:image\/(?:jpeg|png|webp|gif);base64,[A-Za-z0-9+/=]+$/i.test(value),
  'Image must be an http(s) URL or a base64 image data URL',
)
const emailSchema = z.string().trim().email().max(254).transform(value => value.toLowerCase())
const passwordSchema = z.string().min(8).max(128).regex(/^(?=.*[A-Za-z])(?=.*\d)(?=.*[^A-Za-z0-9\s])\S{8,}$/, 'Password must include a letter, number, and symbol and contain no spaces')
const positiveId = z.coerce.number().int().positive()
const reviewerEmails = new Set((process.env.FOUNDATION_REVIEWER_EMAILS ?? '').split(',').map(email => email.trim().toLowerCase()).filter(Boolean))

class HttpError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message)
  }
}

app.disable('x-powered-by')
app.use(cors({
  origin(origin, callback) {
    const allowed = (process.env.CORS_ORIGINS ?? 'http://localhost:5173').split(',').map(value => value.trim()).filter(Boolean)
    if (!origin || allowed.includes(origin)) {
      callback(null, true)
      return
    }
    callback(new HttpError(403, 'Origin is not allowed by CORS'))
  },
}))
app.use(express.json({ limit: '8mb' }))

function parse<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value)
  if (!result.success) throw new HttpError(400, result.error.issues.map(issue => issue.message).join('; '))
  return result.data
}

function idParam(value: string) {
  return parse(positiveId, value)
}

function requireUser(req: Request): AuthUser {
  if (!req.user) throw new HttpError(401, 'Authentication required')
  return req.user
}

function handleErrors(error: unknown, _req: Request, res: Response, _next: NextFunction) {
  if (error instanceof HttpError) {
    res.status(error.status).json({ error: error.message })
    return
  }
  if (error instanceof z.ZodError) {
    res.status(400).json({ error: error.issues.map(issue => issue.message).join('; ') })
    return
  }
  const databaseError = error as { code?: string }
  if (databaseError.code === '23505') {
    res.status(409).json({ error: 'A record with those details already exists' })
    return
  }
  console.error('Unhandled API error', error)
  res.status(500).json({ error: 'Internal server error' })
}

async function loadAuthenticatedUser(req: Request, _res: Response, next: NextFunction) {
  try {
    const result = await pool.query(
      `SELECT id, email, name, avatar, location, coins, profile_image AS "profileImage", role
       FROM users WHERE id = $1`,
      [req.authUserId],
    )
    if (!result.rowCount) throw new HttpError(401, 'Account no longer exists')
    req.user = result.rows[0] as AuthUser
    next()
  } catch (error) {
    next(error)
  }
}

const protectedRoute = [authenticate, loadAuthenticatedUser]

function publicUser(user: AuthUser) {
  return { id: user.id, email: user.email, name: user.name, avatar: user.avatar, location: user.location, coins: user.coins, profileImage: user.profileImage }
}

function listingSelect(where = '') {
  return `SELECT l.id, l.name, l.sport, l.coin_cost AS "coinCost", l.image, l.images,
                 l.size, l.gender, l.color, l.condition, u.name AS seller,
                 l.description, l.cash_estimate AS "cashEstimate", l.meetup_area AS "meetupArea",
                 l.owner_id AS "ownerId", u.email AS "ownerEmail", l.status, l.created_at AS "createdAt"
          FROM listings l JOIN users u ON u.id = l.owner_id ${where}`
}

function donationSelect(where = '') {
  return `SELECT d.id, d.item, d.sport, d.condition, d.location, d.note, u.name AS donor,
                 u.avatar, d.image, d.images, d.owner_id AS "ownerId", u.email AS "ownerEmail",
                 claimant.name AS "claimedBy", d.estimated_cash_value AS "estimatedCashValue",
                 d.estimated_coin_value AS "estimatedCoinValue", d.owner_cash_value AS "ownerCashValue",
                 d.owner_coin_value AS "ownerCoinValue", d.created_at AS "createdAt"
          FROM donations d JOIN users u ON u.id = d.owner_id
          LEFT JOIN users claimant ON claimant.id = d.claimed_by ${where}`
}

app.get('/api/health', async (_req, res) => {
  await pool.query('SELECT 1')
  res.json({ status: 'ok' })
})

app.post('/api/auth/register', async (req, res) => {
  const body = parse(z.object({
    name: z.string().trim().min(2).max(100),
    email: emailSchema,
    password: passwordSchema,
    location: z.string().trim().max(120).optional().default(''),
  }), req.body)
  const passwordHash = await hashPassword(body.password)
  const avatar = body.name.split(/\s+/).slice(0, 2).map(part => Array.from(part)[0]?.toUpperCase() ?? '').join('')
  const role = reviewerEmails.has(body.email) ? 'reviewer' : 'user'
  const result = await pool.query(
    `INSERT INTO users (email, password_hash, name, avatar, location, role)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, email, name, avatar, location, coins, profile_image AS "profileImage"`,
    [body.email, passwordHash, body.name, avatar, body.location, role],
  )
  const user = result.rows[0]
  res.status(201).json({ token: signToken(user.id), user })
})

app.post('/api/auth/login', async (req, res) => {
  const body = parse(z.object({ email: emailSchema, password: z.string().min(1).max(128) }), req.body)
  const result = await pool.query(
    `SELECT id, email, name, avatar, location, coins, profile_image AS "profileImage", password_hash
     FROM users WHERE email = $1`,
    [body.email],
  )
  const user = result.rows[0]
  if (!user || !(await verifyPassword(body.password, user.password_hash))) {
    throw new HttpError(401, 'Email or password is incorrect')
  }
  delete user.password_hash
  res.json({ token: signToken(user.id), user })
})

app.get('/api/auth/me', ...protectedRoute, (req, res) => {
  res.json({ user: publicUser(requireUser(req)) })
})

app.get('/api/profile', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const [foundation, stats] = await Promise.all([
    pool.query(
      `SELECT applicant_type AS "applicantType", beneficiary_name AS "beneficiaryName",
              connection, need, status, submitted_at AS "submittedAt"
       FROM foundation_applications WHERE user_id = $1`,
      [user.id],
    ),
    pool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM listings WHERE owner_id = $1 AND status != 'removed') AS "listingCount",
         (SELECT COUNT(*)::int FROM exchanges WHERE buyer_id = $1 AND status = 'completed') AS "purchaseCount",
         (SELECT COUNT(*)::int FROM exchanges WHERE seller_id = $1 AND status = 'completed') AS "saleCount",
         (SELECT COUNT(*)::int FROM donations WHERE owner_id = $1) AS "donationCount"`,
      [user.id],
    ),
  ])
  res.json({ user: publicUser(user), foundationApplication: foundation.rows[0] ?? null, stats: stats.rows[0] })
})

app.patch('/api/profile', ...protectedRoute, async (req, res) => {
  const body = parse(z.object({
    name: z.string().trim().min(2).max(100).optional(),
    location: z.string().trim().max(120).optional(),
    profileImage: imageSchema.nullable().optional(),
  }).refine(value => Object.keys(value).length > 0, 'At least one profile field is required'), req.body)
  const user = requireUser(req)
  const result = await pool.query(
    `UPDATE users SET
       name = COALESCE($2, name),
       location = COALESCE($3, location),
       profile_image = CASE WHEN $4::boolean THEN $5 ELSE profile_image END,
       updated_at = NOW()
     WHERE id = $1
     RETURNING id, email, name, avatar, location, coins, profile_image AS "profileImage"`,
    [user.id, body.name ?? null, body.location ?? null, Object.hasOwn(body, 'profileImage'), body.profileImage ?? null],
  )
  res.json({ user: result.rows[0] })
})

app.get('/api/dashboard', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const [listings, myListings, donations, wishlist, conversations, transactions, purchases, pending, foundationRequests, achievements] = await Promise.all([
    pool.query(`${listingSelect('WHERE l.status = \'active\' AND l.owner_id <> $1 ORDER BY l.created_at DESC LIMIT 100')}`, [user.id]),
    pool.query(`${listingSelect('WHERE l.owner_id = $1 AND l.status <> \'removed\' ORDER BY l.created_at DESC')}`, [user.id]),
    pool.query(`${donationSelect('ORDER BY d.created_at DESC LIMIT 100')}`),
    pool.query(
      `SELECT w.id, w.item, w.sport, w.note, w.created_at AS "createdAt", u.name AS author,
              u.avatar, u.email AS "ownerEmail", w.owner_id AS "ownerId"
       FROM wishlist_requests w JOIN users u ON u.id = w.owner_id ORDER BY w.created_at DESC LIMIT 100`,
    ),
    pool.query(
      `SELECT c.id, c.sport, other.id AS "participantId", other.name, other.avatar, other.email,
              last.text AS "lastMessage", last.created_at AS "lastMessageAt"
       FROM conversations c
       JOIN conversation_participants mine ON mine.conversation_id = c.id AND mine.user_id = $1
       JOIN conversation_participants theirs ON theirs.conversation_id = c.id AND theirs.user_id <> $1
       JOIN users other ON other.id = theirs.user_id
       LEFT JOIN LATERAL (SELECT text, created_at FROM messages WHERE conversation_id = c.id ORDER BY created_at DESC LIMIT 1) last ON TRUE
       ORDER BY COALESCE(last.created_at, c.created_at) DESC`,
      [user.id],
    ),
    pool.query(
      `SELECT id, amount, item_name AS "itemName", type, note, created_at AS "createdAt"
       FROM coin_transactions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [user.id],
    ),
    pool.query(
      `SELECT e.id AS "exchangeId", e.listing_id AS "listingId", l.name, l.coin_cost AS "coinCost",
              l.image, e.created_at AS "createdAt"
       FROM exchanges e JOIN listings l ON l.id = e.listing_id
       WHERE e.buyer_id = $1 AND e.status = 'completed' ORDER BY e.completed_at DESC`,
      [user.id],
    ),
    pool.query(
      `SELECT listing_id AS "listingId" FROM exchanges WHERE buyer_id = $1 AND status = 'pending'`,
      [user.id],
    ),
    pool.query(`SELECT listing_id AS "listingId" FROM foundation_requests WHERE user_id = $1`, [user.id]),
    pool.query(`SELECT status, applicant_type AS "applicantType", beneficiary_name AS "beneficiaryName", connection, need, submitted_at AS "submittedAt" FROM foundation_applications WHERE user_id = $1`, [user.id]),
  ])
  res.json({
    user: publicUser(user),
    listings: listings.rows,
    myListings: myListings.rows,
    donations: donations.rows,
    wishlistRequests: wishlist.rows,
    conversations: conversations.rows.map(row => ({ ...row, online: false })),
    coinTransactions: transactions.rows,
    purchases: purchases.rows,
    pendingExchanges: pending.rows.map(row => row.listingId),
    foundationRequests: foundationRequests.rows.map(row => row.listingId),
    foundationApplication: achievements.rows[0] ?? null,
  })
})

app.get('/api/marketplace', ...protectedRoute, async (req, res) => {
  const query = parse(z.object({
    q: z.string().trim().max(100).optional(),
    sport: z.string().trim().max(60).optional(),
    size: z.string().trim().max(30).optional(),
    gender: z.string().trim().max(30).optional(),
    condition: z.string().trim().max(40).optional(),
    minCoins: z.coerce.number().int().min(0).optional(),
    maxCoins: z.coerce.number().int().min(1).optional(),
    limit: z.coerce.number().int().min(1).max(100).default(50),
  }), req.query)
  const values: unknown[] = [requireUser(req).id]
  const filters = ['l.status = \'active\'', 'l.owner_id <> $1']
  const add = (value: unknown) => {
    values.push(value)
    return `$${values.length}`
  }
  if (query.q) {
    const parameter = add(`%${query.q}%`)
    filters.push(`(l.name ILIKE ${parameter} OR l.sport ILIKE ${parameter} OR l.description ILIKE ${parameter})`)
  }
  if (query.sport) filters.push(`l.sport = ${add(query.sport)}`)
  if (query.size) filters.push(`l.size = ${add(query.size)}`)
  if (query.gender) filters.push(`l.gender = ${add(query.gender)}`)
  if (query.condition) filters.push(`l.condition = ${add(query.condition)}`)
  if (query.minCoins !== undefined) filters.push(`l.coin_cost >= ${add(query.minCoins)}`)
  if (query.maxCoins !== undefined) filters.push(`l.coin_cost <= ${add(query.maxCoins)}`)
  const limit = add(query.limit)
  const result = await pool.query(`${listingSelect(`WHERE ${filters.join(' AND ')} ORDER BY l.created_at DESC LIMIT ${limit}`)}`, values)
  res.json({ items: result.rows })
})

app.get('/api/listings/mine', ...protectedRoute, async (req, res) => {
  const result = await pool.query(`${listingSelect('WHERE l.owner_id = $1 AND l.status <> \'removed\' ORDER BY l.created_at DESC')}`, [requireUser(req).id])
  res.json({ items: result.rows })
})

app.post('/api/listings', ...protectedRoute, async (req, res) => {
  const body = parse(z.object({
    name: z.string().trim().min(1).max(140),
    sport: z.string().trim().min(1).max(60),
    coinCost: z.number().int().positive().max(1_000_000),
    image: imageSchema,
    images: z.array(imageSchema).min(1).max(6),
    size: z.string().trim().max(30).optional(),
    gender: z.enum(['Men', 'Women', 'Kids', 'Unisex']).optional(),
    color: z.string().trim().max(40).optional(),
    condition: z.string().trim().max(40).optional(),
    description: z.string().trim().min(1).max(4000),
    cashEstimate: z.number().min(0).max(1_000_000),
    meetupArea: z.string().trim().max(120).optional(),
  }), req.body)
  const user = requireUser(req)
  const result = await pool.query(
    `INSERT INTO listings (owner_id, name, sport, coin_cost, image, images, size, gender, color, condition, description, cash_estimate, meetup_area)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
     RETURNING id, name, sport, coin_cost AS "coinCost", image, images, size, gender, color, condition,
               description, cash_estimate AS "cashEstimate", meetup_area AS "meetupArea", status`,
    [user.id, body.name, body.sport, body.coinCost, body.image, body.images, body.size ?? null, body.gender ?? null, body.color ?? null, body.condition ?? null, body.description, body.cashEstimate, body.meetupArea ?? user.location],
  )
  res.status(201).json({ item: { ...result.rows[0], seller: user.name, ownerId: user.id, ownerEmail: user.email } })
})

app.patch('/api/listings/:id', ...protectedRoute, async (req, res) => {
  const id = idParam(req.params.id)
  const body = parse(z.object({ status: z.literal('removed') }), req.body)
  const result = await pool.query(
    `UPDATE listings SET status = $3 WHERE id = $1 AND owner_id = $2 AND status = 'active'
     RETURNING id, status`,
    [id, requireUser(req).id, body.status],
  )
  if (!result.rowCount) throw new HttpError(404, 'Active listing not found')
  res.json({ listing: result.rows[0] })
})

app.post('/api/listings/:id/exchanges', ...protectedRoute, async (req, res) => {
  const listingId = idParam(req.params.id)
  const user = requireUser(req)
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const listing = await client.query(`SELECT id, owner_id FROM listings WHERE id = $1 AND status = 'active' FOR UPDATE`, [listingId])
    if (!listing.rowCount) throw new HttpError(404, 'Active listing not found')
    if (listing.rows[0].owner_id === user.id) throw new HttpError(400, 'You cannot request your own listing')
    const result = await client.query(
      `INSERT INTO exchanges (listing_id, buyer_id, seller_id) VALUES ($1, $2, $3) RETURNING id, listing_id AS "listingId", status, created_at AS "createdAt"`,
      [listingId, user.id, listing.rows[0].owner_id],
    )
    await client.query('COMMIT')
    res.status(201).json({ exchange: result.rows[0] })
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
})

app.get('/api/exchanges/mine', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const result = await pool.query(
    `SELECT e.id, e.listing_id AS "listingId", e.buyer_id AS "buyerId", e.seller_id AS "sellerId",
            e.status, e.buyer_confirmed_at AS "buyerConfirmedAt", e.seller_confirmed_at AS "sellerConfirmedAt",
            e.created_at AS "createdAt", e.completed_at AS "completedAt", l.name AS "itemName",
            l.coin_cost AS "coinCost", l.image, buyer.name AS "buyerName", seller.name AS "sellerName"
     FROM exchanges e JOIN listings l ON l.id = e.listing_id
     JOIN users buyer ON buyer.id = e.buyer_id JOIN users seller ON seller.id = e.seller_id
     WHERE e.buyer_id = $1 OR e.seller_id = $1 ORDER BY e.created_at DESC`,
    [user.id],
  )
  res.json({ exchanges: result.rows })
})

app.post('/api/exchanges/:id/confirm', ...protectedRoute, async (req, res) => {
  const exchangeId = idParam(req.params.id)
  const user = requireUser(req)
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const exchange = await client.query(
      `SELECT e.id, e.listing_id, e.buyer_id, e.seller_id, e.status, e.buyer_confirmed_at, e.seller_confirmed_at,
              l.name AS item_name, l.coin_cost, l.status AS listing_status
       FROM exchanges e JOIN listings l ON l.id = e.listing_id WHERE e.id = $1 FOR UPDATE OF e`,
      [exchangeId],
    )
    if (!exchange.rowCount) throw new HttpError(404, 'Exchange not found')
    const row = exchange.rows[0]
    if (row.buyer_id !== user.id && row.seller_id !== user.id) throw new HttpError(403, 'You are not part of this exchange')
    if (row.status !== 'pending') throw new HttpError(409, 'Exchange is no longer pending')
    if (row.listing_status !== 'active') throw new HttpError(409, 'Listing is no longer active')
    const isBuyer = row.buyer_id === user.id
    await client.query(
      `UPDATE exchanges SET ${isBuyer ? 'buyer_confirmed_at' : 'seller_confirmed_at'} = COALESCE(${isBuyer ? 'buyer_confirmed_at' : 'seller_confirmed_at'}, NOW()) WHERE id = $1`,
      [exchangeId],
    )
    const confirmations = await client.query(
      `SELECT buyer_confirmed_at IS NOT NULL AS "buyerConfirmed", seller_confirmed_at IS NOT NULL AS "sellerConfirmed"
       FROM exchanges WHERE id = $1`,
      [exchangeId],
    )
    let completed = false
    if (confirmations.rows[0].buyerConfirmed && confirmations.rows[0].sellerConfirmed) {
      const listing = await client.query(`UPDATE listings SET status = 'completed' WHERE id = $1 AND status = 'active' RETURNING id`, [row.listing_id])
      if (!listing.rowCount) throw new HttpError(409, 'Listing has already been exchanged')
      await client.query(`UPDATE exchanges SET status = 'completed', completed_at = NOW() WHERE id = $1`, [exchangeId])
      await client.query(`UPDATE users SET coins = coins - $2, updated_at = NOW() WHERE id = $1`, [row.buyer_id, row.coin_cost])
      await client.query(`UPDATE users SET coins = coins + $2, updated_at = NOW() WHERE id = $1`, [row.seller_id, row.coin_cost])
      await client.query(
        `INSERT INTO coin_transactions (user_id, exchange_id, amount, item_name, type, note)
         VALUES ($1, $3, $4, $5, 'spent', 'Completed Community Exchange'),
                ($2, $3, -$4, $5, 'earned', 'Completed Community Exchange')`,
        [row.buyer_id, row.seller_id, exchangeId, -row.coin_cost, row.item_name],
      )
      completed = true
    }
    await client.query('COMMIT')
    res.json({
      exchange: { id: exchangeId, status: completed ? 'completed' : 'pending', buyerConfirmed: confirmations.rows[0].buyerConfirmed || isBuyer, sellerConfirmed: confirmations.rows[0].sellerConfirmed || !isBuyer },
      completed,
    })
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
})

app.post('/api/exchanges/:id/cancel', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const result = await pool.query(
    `UPDATE exchanges SET status = 'cancelled'
     WHERE id = $1 AND status = 'pending' AND (buyer_id = $2 OR seller_id = $2)
     RETURNING id, status`,
    [idParam(req.params.id), user.id],
  )
  if (!result.rowCount) throw new HttpError(404, 'Pending exchange not found')
  res.json({ exchange: result.rows[0] })
})

app.get('/api/donations', ...protectedRoute, async (_req, res) => {
  const result = await pool.query(`${donationSelect('ORDER BY d.created_at DESC LIMIT 100')}`)
  res.json({ items: result.rows })
})

app.post('/api/donations', ...protectedRoute, async (req, res) => {
  const body = parse(z.object({
    item: z.string().trim().min(1).max(140),
    sport: z.string().trim().min(1).max(60),
    condition: z.string().trim().min(1).max(40),
    location: z.string().trim().min(1).max(120),
    note: z.string().trim().max(2000).default('Free to an athlete or community group who can use it.'),
    images: z.array(imageSchema).min(1).max(6),
    estimatedCashValue: z.number().min(0).optional(),
    estimatedCoinValue: z.number().int().min(0).optional(),
    ownerCashValue: z.number().positive().optional(),
    ownerCoinValue: z.number().int().positive().optional(),
  }), req.body)
  const user = requireUser(req)
  const result = await pool.query(
    `INSERT INTO donations (owner_id, item, sport, condition, location, note, image, images, estimated_cash_value, estimated_coin_value, owner_cash_value, owner_coin_value)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
     RETURNING id, item, sport, condition, location, note, image, images,
               estimated_cash_value AS "estimatedCashValue", estimated_coin_value AS "estimatedCoinValue",
               owner_cash_value AS "ownerCashValue", owner_coin_value AS "ownerCoinValue"`,
    [user.id, body.item, body.sport, body.condition, body.location, body.note, body.images[0], body.images, body.estimatedCashValue ?? null, body.estimatedCoinValue ?? null, body.ownerCashValue ?? null, body.ownerCoinValue ?? null],
  )
  res.status(201).json({ donation: { ...result.rows[0], ownerId: user.id, ownerEmail: user.email, donor: user.name, avatar: user.avatar, claimedBy: null } })
})

app.post('/api/donations/:id/claim', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const result = await pool.query(
    `UPDATE donations SET claimed_by = $2
     WHERE id = $1 AND owner_id <> $2 AND claimed_by IS NULL
     RETURNING id, item, claimed_by AS "claimedBy"`,
    [idParam(req.params.id), user.id],
  )
  if (!result.rowCount) throw new HttpError(409, 'Donation is unavailable or already claimed')
  res.json({ donation: result.rows[0] })
})

app.get('/api/wishlist-requests', ...protectedRoute, async (_req, res) => {
  const result = await pool.query(
    `SELECT w.id, w.item, w.sport, w.note, w.created_at AS "createdAt", u.name AS author,
            u.avatar, u.email AS "ownerEmail", w.owner_id AS "ownerId"
     FROM wishlist_requests w JOIN users u ON u.id = w.owner_id ORDER BY w.created_at DESC LIMIT 100`,
  )
  res.json({ requests: result.rows })
})

app.post('/api/wishlist-requests', ...protectedRoute, async (req, res) => {
  const body = parse(z.object({
    item: z.string().trim().min(1).max(140),
    sport: z.string().trim().min(1).max(60),
    note: z.string().trim().max(2000).default('Let me know if you have one available.'),
  }), req.body)
  const user = requireUser(req)
  const result = await pool.query(
    `INSERT INTO wishlist_requests (owner_id, item, sport, note)
     VALUES ($1, $2, $3, $4) RETURNING id, item, sport, note, created_at AS "createdAt"`,
    [user.id, body.item, body.sport, body.note],
  )
  res.status(201).json({ request: { ...result.rows[0], ownerId: user.id, ownerEmail: user.email, author: user.name, avatar: user.avatar } })
})

app.delete('/api/wishlist-requests/:id', ...protectedRoute, async (req, res) => {
  const result = await pool.query(`DELETE FROM wishlist_requests WHERE id = $1 AND owner_id = $2 RETURNING id`, [idParam(req.params.id), requireUser(req).id])
  if (!result.rowCount) throw new HttpError(404, 'Request not found')
  res.status(204).end()
})

app.get('/api/conversations', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const result = await pool.query(
    `SELECT c.id, c.sport, other.id AS "participantId", other.name, other.avatar, other.email,
            last.text AS "lastMessage", last.created_at AS "lastMessageAt"
     FROM conversations c
     JOIN conversation_participants mine ON mine.conversation_id = c.id AND mine.user_id = $1
     JOIN conversation_participants theirs ON theirs.conversation_id = c.id AND theirs.user_id <> $1
     JOIN users other ON other.id = theirs.user_id
     LEFT JOIN LATERAL (SELECT text, created_at FROM messages WHERE conversation_id = c.id ORDER BY created_at DESC LIMIT 1) last ON TRUE
     ORDER BY COALESCE(last.created_at, c.created_at) DESC`,
    [user.id],
  )
  res.json({ conversations: result.rows.map(row => ({ ...row, online: false })) })
})

app.get('/api/users', ...protectedRoute, async (req, res) => {
  const query = parse(z.object({ q: z.string().trim().min(1).max(100) }), req.query)
  const user = requireUser(req)
  const result = await pool.query(
    `SELECT id, name, avatar, location FROM users
     WHERE id <> $1 AND (name ILIKE $2 OR location ILIKE $2)
     ORDER BY name LIMIT 20`,
    [user.id, `%${query.q}%`],
  )
  res.json({ users: result.rows })
})

app.post('/api/conversations', ...protectedRoute, async (req, res) => {
  const body = parse(z.object({
    participantId: positiveId,
    sport: z.string().trim().max(60).default(''),
  }), req.body)
  const user = requireUser(req)
  if (body.participantId === user.id) throw new HttpError(400, 'Cannot start a conversation with yourself')
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const participant = await client.query('SELECT id FROM users WHERE id = $1', [body.participantId])
    if (!participant.rowCount) throw new HttpError(404, 'User not found')
    const existing = await client.query(
      `SELECT c.id FROM conversations c
       JOIN conversation_participants a ON a.conversation_id = c.id AND a.user_id = $1
       JOIN conversation_participants b ON b.conversation_id = c.id AND b.user_id = $2
       WHERE (SELECT COUNT(*) FROM conversation_participants p WHERE p.conversation_id = c.id) = 2
       LIMIT 1`,
      [user.id, body.participantId],
    )
    let conversationId: number
    if (existing.rowCount) {
      conversationId = existing.rows[0].id
    } else {
      const created = await client.query(`INSERT INTO conversations (sport) VALUES ($1) RETURNING id`, [body.sport])
      conversationId = created.rows[0].id
      await client.query(
        `INSERT INTO conversation_participants (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
        [conversationId, user.id, body.participantId],
      )
    }
    const details = await client.query(
      `SELECT u.id AS "participantId", u.name, u.avatar, u.email FROM users u WHERE u.id = $1`,
      [body.participantId],
    )
    await client.query('COMMIT')
    res.status(existing.rowCount ? 200 : 201).json({ conversation: { id: conversationId, sport: body.sport, ...details.rows[0], online: false } })
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
})

async function ensureConversationParticipant(conversationId: number, userId: number) {
  const result = await pool.query(`SELECT 1 FROM conversation_participants WHERE conversation_id = $1 AND user_id = $2`, [conversationId, userId])
  if (!result.rowCount) throw new HttpError(404, 'Conversation not found')
}

app.get('/api/conversations/:id/messages', ...protectedRoute, async (req, res) => {
  const conversationId = idParam(req.params.id)
  const user = requireUser(req)
  await ensureConversationParticipant(conversationId, user.id)
  const result = await pool.query(
    `SELECT m.id, m.sender_id AS "senderId", m.text, m.created_at AS "createdAt"
     FROM messages m WHERE m.conversation_id = $1 ORDER BY m.created_at`,
    [conversationId],
  )
  res.json({ messages: result.rows.map(message => ({ ...message, sender: message.senderId === user.id ? 'me' : 'them' })) })
})

app.post('/api/conversations/:id/messages', ...protectedRoute, async (req, res) => {
  const conversationId = idParam(req.params.id)
  const user = requireUser(req)
  const body = parse(z.object({ text: z.string().trim().min(1).max(4000) }), req.body)
  await ensureConversationParticipant(conversationId, user.id)
  const result = await pool.query(
    `INSERT INTO messages (conversation_id, sender_id, text) VALUES ($1, $2, $3)
     RETURNING id, sender_id AS "senderId", text, created_at AS "createdAt"`,
    [conversationId, user.id, body.text],
  )
  res.status(201).json({ message: { ...result.rows[0], sender: 'me' } })
})

app.get('/api/foundation/application', ...protectedRoute, async (req, res) => {
  const result = await pool.query(
    `SELECT id, applicant_type AS "applicantType", beneficiary_name AS "beneficiaryName",
            connection, need, status, submitted_at AS "submittedAt", reviewed_at AS "reviewedAt"
     FROM foundation_applications WHERE user_id = $1`,
    [requireUser(req).id],
  )
  res.json({ application: result.rows[0] ?? null })
})

app.get('/api/foundation/applications', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  if (user.role !== 'reviewer') throw new HttpError(403, 'Foundation reviewer access required')
  const query = parse(z.object({
    status: z.enum(['pending', 'approved', 'denied']).optional(),
  }), req.query)
  const result = await pool.query(
    `SELECT fa.id, fa.user_id AS "userId", u.name, u.email, fa.applicant_type AS "applicantType",
            fa.beneficiary_name AS "beneficiaryName", fa.connection, fa.need, fa.status,
            fa.submitted_at AS "submittedAt", fa.reviewed_at AS "reviewedAt"
     FROM foundation_applications fa JOIN users u ON u.id = fa.user_id
     WHERE $1::text IS NULL OR fa.status = $1
     ORDER BY fa.submitted_at DESC LIMIT 100`,
    [query.status ?? null],
  )
  res.json({ applications: result.rows })
})

app.post('/api/foundation/application', ...protectedRoute, async (req, res) => {
  const body = parse(z.object({
    applicantType: z.enum(['referred-family', 'playmore-family', 'requesting-for-someone']),
    beneficiaryName: z.string().trim().min(1).max(120),
    connection: z.string().trim().min(1).max(500),
    need: z.string().trim().min(1).max(3000),
  }), req.body)
  const user = requireUser(req)
  const result = await pool.query(
    `INSERT INTO foundation_applications (user_id, applicant_type, beneficiary_name, connection, need)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (user_id) DO UPDATE SET applicant_type = EXCLUDED.applicant_type,
       beneficiary_name = EXCLUDED.beneficiary_name, connection = EXCLUDED.connection,
       need = EXCLUDED.need, status = 'pending', submitted_at = NOW(), reviewed_at = NULL
     RETURNING id, applicant_type AS "applicantType", beneficiary_name AS "beneficiaryName",
               connection, need, status, submitted_at AS "submittedAt"`,
    [user.id, body.applicantType, body.beneficiaryName, body.connection, body.need],
  )
  res.status(201).json({ application: result.rows[0] })
})

app.patch('/api/foundation/application/:id/review', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  if (user.role !== 'reviewer') throw new HttpError(403, 'Foundation reviewer access required')
  const body = parse(z.object({ status: z.enum(['approved', 'denied']) }), req.body)
  const client = await pool.connect()
  try {
    await client.query('BEGIN')
    const result = await client.query(
      `UPDATE foundation_applications SET status = $2, reviewed_at = NOW()
       WHERE id = $1 RETURNING id, user_id AS "userId", status`,
      [idParam(req.params.id), body.status],
    )
    if (!result.rowCount) throw new HttpError(404, 'Application not found')
    if (body.status === 'approved') {
      await client.query(
        `UPDATE foundation_requests SET status = 'approved'
         WHERE user_id = $1 AND status = 'pending'`,
        [result.rows[0].userId],
      )
    } else {
      await client.query(
        `UPDATE foundation_requests SET status = 'denied'
         WHERE user_id = $1 AND status = 'pending'`,
        [result.rows[0].userId],
      )
    }
    await client.query('COMMIT')
    res.json({ application: result.rows[0] })
  } catch (error) {
    await client.query('ROLLBACK')
    throw error
  } finally {
    client.release()
  }
})

app.get('/api/foundation/requests', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const result = await pool.query(
    `SELECT fr.id, fr.listing_id AS "listingId", fr.status, fr.created_at AS "createdAt",
            l.name AS "itemName", l.image, l.coin_cost AS "coinCost"
     FROM foundation_requests fr JOIN listings l ON l.id = fr.listing_id
     WHERE fr.user_id = $1 ORDER BY fr.created_at DESC`,
    [user.id],
  )
  res.json({ requests: result.rows })
})

app.post('/api/foundation/requests', ...protectedRoute, async (req, res) => {
  const user = requireUser(req)
  const body = parse(z.object({ listingId: positiveId }), req.body)
  const result = await pool.query(
    `INSERT INTO foundation_requests (user_id, listing_id, status)
     SELECT $1, l.id, CASE WHEN fa.status = 'approved' THEN 'approved' ELSE 'pending' END
     FROM listings l LEFT JOIN foundation_applications fa ON fa.user_id = $1
     WHERE l.id = $2 AND l.status = 'active' AND l.owner_id <> $1
     ON CONFLICT (user_id, listing_id) DO NOTHING
     RETURNING id, listing_id AS "listingId", status, created_at AS "createdAt"`,
    [user.id, body.listingId],
  )
  if (!result.rowCount) {
    const existing = await pool.query(
      `SELECT id, listing_id AS "listingId", status, created_at AS "createdAt" FROM foundation_requests WHERE user_id = $1 AND listing_id = $2`,
      [user.id, body.listingId],
    )
    if (existing.rowCount) {
      res.json({ request: existing.rows[0] })
      return
    }
    throw new HttpError(404, 'Available listing not found')
  }
  res.status(201).json({ request: result.rows[0] })
})

app.use((_req, res) => res.status(404).json({ error: 'Route not found' }))
app.use(handleErrors)

export default app
