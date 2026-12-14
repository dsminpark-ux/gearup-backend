import './env.js'
import app from './app.js'
import { pool } from './db.js'

const port = Number(process.env.PORT ?? 3000)
const server = app.listen(port, '0.0.0.0', () => {
  console.log(`Playmore API listening on port ${port}`)
})

function shutdown() {
  server.close(() => {
    void pool.end().then(() => process.exit(0))
  })
}

process.on('SIGTERM', shutdown)
process.on('SIGINT', shutdown)
