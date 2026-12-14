# Playmore backend

REST API for the Playmore sports-equipment community app. It uses Express, TypeScript, and PostgreSQL; Neon is the recommended PostgreSQL host and Render is the recommended deployment target.

## Linked Neon project

This repository is linked to the [GearUp Neon project](https://console.neon.tech/app/projects/soft-bird-88403201/) in organization `org-ancient-water-30730386`, using its `production` branch. The backend schema has been applied to that branch. Neon CLI stores local connection variables in the ignored `.env.local`; the backend loads that file for local development. The Neon service policy is in [`neon.ts`](./neon.ts).

## Requirements

- Node.js 20+
- A Neon PostgreSQL database
- A random JWT signing secret of at least 32 characters

## Run locally

1. Link the repository with Neon CLI (`neon init`); it writes the linked branch's credentials to the ignored `.env.local` file. If you are not using Neon CLI, copy `.env.example` to `.env` instead.
2. Set `JWT_SECRET` to a random secret and `CORS_ORIGINS` to the frontend origin (for example `http://localhost:5173`). The app reads `.env.local` first, then `.env`; environment variables already set by the deployment platform take precedence.
3. Install dependencies and initialize the schema:

   ```sh
   npm install
   npm run db:migrate
   ```

4. Start the API:

   ```sh
   npm run dev
   ```

The API listens on port `3000` by default. `GET /api/health` checks both the HTTP server and database connection.

## Neon and Render

1. Create a Neon project and database. Set `DATABASE_URL` to the Neon connection string, preferably the pooled connection string for the running service; keep its TLS/SSL option enabled.
2. Create a Render **Web Service** from this repository. Use:
   - Build command: `npm ci && npm run build`
   - Pre-deploy command: `npm run db:migrate`
   - Start command: `npm start`
3. Add these Render environment variables:
   - `DATABASE_URL`: Neon connection string.
   - `JWT_SECRET`: a unique random value of at least 32 characters.
   - `CORS_ORIGINS`: comma-separated allowed frontend origins, such as `https://your-frontend.example`.
   - `NODE_ENV`: `production`.
   - `FOUNDATION_REVIEWER_EMAILS`: optional comma-separated account emails that should receive Foundation reviewer access. Set before creating those accounts.
4. Configure the frontend's API base URL to the Render service URL (for Vite, `VITE_API_URL=https://your-service.onrender.com`). The frontend currently uses browser `localStorage` and does not call this API yet; it must send `Authorization: Bearer <token>` on protected requests and replace its local persistence before backend data is used.

The service binds to Render's `PORT` environment variable and `0.0.0.0`. Do not commit `.env` or production secrets.

## API

All JSON responses use camelCase. Errors use `{ "error": "..." }`. Protected endpoints require `Authorization: Bearer <token>`. Access tokens expire after seven days. Registration starts users with zero community coins; coins are adjusted transactionally after both sides confirm an equipment exchange. As in the current frontend prototype, a completed purchase may take a buyer's balance below zero.

### Authentication and account

| Method | Path | Auth | Purpose |
|---|---|---:|---|
| `GET` | `/api/health` | No | API and database readiness |
| `POST` | `/api/auth/register` | No | Create an account; body: `{ "name", "email", "password", "location?" }` |
| `POST` | `/api/auth/login` | No | Sign in; body: `{ "email", "password" }` |
| `GET` | `/api/auth/me` | Yes | Current account |
| `GET` | `/api/profile` | Yes | Profile, Foundation application, and account stats |
| `PATCH` | `/api/profile` | Yes | Update `name`, `location`, and/or `profileImage` |
| `GET` | `/api/dashboard` | Yes | Dashboard data (user, listings, donations, requests, messages/conversations, purchases, and coin transactions) |

Passwords must be at least eight characters and contain a letter, number, and symbol. Listing/donation photos accept `http(s)` image URLs or base64 image data URLs, up to six per post. For a production launch, use an object-storage service for images rather than keeping large data URLs in PostgreSQL.

### Marketplace and exchanges

| Method | Path | Auth | Purpose |
|---|---|---:|---|
| `GET` | `/api/marketplace` | Yes | Browse active listings; optional `q`, `sport`, `size`, `gender`, `condition`, `minCoins`, `maxCoins`, and `limit` query parameters |
| `GET` | `/api/listings/mine` | Yes | Current user's listings |
| `POST` | `/api/listings` | Yes | Publish a listing; fields include `name`, `sport`, `coinCost`, `image`, `images`, `description`, `cashEstimate`, and optional size/condition/meetup fields |
| `PATCH` | `/api/listings/:id` | Yes | Remove your active listing with `{ "status": "removed" }` |
| `POST` | `/api/listings/:id/exchanges` | Yes | Start a pending exchange |
| `GET` | `/api/exchanges/mine` | Yes | Exchanges where the current user is buyer or seller |
| `POST` | `/api/exchanges/:id/confirm` | Yes | Confirm pickup/handoff; coins transfer only after buyer and seller both confirm |
| `POST` | `/api/exchanges/:id/cancel` | Yes | Cancel a pending exchange |

Exchange completion is transactional: it closes the listing, updates both balances, and records the buyer's spend and seller's earnings once both participants confirm.

### Donations and equipment requests

| Method | Path | Auth | Purpose |
|---|---|---:|---|
| `GET` | `/api/donations` | Yes | Browse community donations |
| `POST` | `/api/donations` | Yes | Post a free donation |
| `POST` | `/api/donations/:id/claim` | Yes | Claim another user's unclaimed donation |
| `GET` | `/api/wishlist-requests` | Yes | Browse equipment requests |
| `POST` | `/api/wishlist-requests` | Yes | Create an equipment request |
| `DELETE` | `/api/wishlist-requests/:id` | Yes | Delete your request |

### Conversations and messaging

| Method | Path | Auth | Purpose |
|---|---|---:|---|
| `GET` | `/api/users?q=...` | Yes | Search users by name or location to start a conversation |
| `GET` | `/api/conversations` | Yes | List current user's conversations |
| `POST` | `/api/conversations` | Yes | Create/open a conversation; body: `{ "participantId": 123, "sport": "Basketball" }` |
| `GET` | `/api/conversations/:id/messages` | Yes | Read messages in a conversation |
| `POST` | `/api/conversations/:id/messages` | Yes | Send `{ "text": "..." }` |

### GearUp Foundation

| Method | Path | Auth | Purpose |
|---|---|---:|---|
| `GET` | `/api/foundation/application` | Yes | Read your application |
| `GET` | `/api/foundation/applications` | Reviewer | Review queue; optional `status` filter |
| `POST` | `/api/foundation/application` | Yes | Submit or update `{ "applicantType", "beneficiaryName", "connection", "need" }` |
| `POST` | `/api/foundation/requests` | Yes | Request an available listing through the Foundation with `{ "listingId": 123 }` |
| `GET` | `/api/foundation/requests` | Yes | Read your Foundation item requests |
| `PATCH` | `/api/foundation/application/:id/review` | Reviewer | Approve or deny with `{ "status": "approved" }` or `{ "status": "denied" }` |

Reviewer access is granted to email addresses listed in `FOUNDATION_REVIEWER_EMAILS` when the accounts are registered. Foundation application review endpoints require that role.
