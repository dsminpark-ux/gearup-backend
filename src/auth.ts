import './env.js'
import bcrypt from 'bcryptjs'
import jwt, { type JwtPayload } from 'jsonwebtoken'
import type { NextFunction, Request, Response } from 'express'

const secret = process.env.JWT_SECRET ?? ''

if (!secret || secret.length < 32) {
  throw new Error('JWT_SECRET must be set to a random value of at least 32 characters')
}

export type AuthUser = { id: number; email: string; name: string; avatar: string; location: string; coins: number; profileImage: string | null; role: string }

declare global {
  namespace Express {
    interface Request {
      user?: AuthUser
    }
  }
}

export function signToken(userId: number) {
  return jwt.sign({ sub: String(userId) }, secret, { expiresIn: '7d' })
}

export function verifyToken(token: string): number {
  const payload = jwt.verify(token, secret) as JwtPayload
  const userId = Number(payload.sub)
  if (!Number.isSafeInteger(userId) || userId < 1) throw new Error('Invalid token subject')
  return userId
}

export async function hashPassword(password: string) {
  return bcrypt.hash(password, 12)
}

export async function verifyPassword(password: string, hash: string) {
  return bcrypt.compare(password, hash)
}

export function authenticate(req: Request, res: Response, next: NextFunction) {
  const authorization = req.header('authorization')
  const token = authorization?.startsWith('Bearer ') ? authorization.slice(7) : ''
  if (!token) {
    res.status(401).json({ error: 'Authentication required' })
    return
  }
  try {
    req.authUserId = verifyToken(token)
    next()
  } catch {
    res.status(401).json({ error: 'Invalid or expired authentication token' })
  }
}

declare global {
  namespace Express {
    interface Request {
      authUserId?: number
    }
  }
}
