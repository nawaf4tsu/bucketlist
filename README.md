# 🌟 Bucket List App — Node.js + MongoDB (Session Auth)

No JWT secret needed — uses server-side sessions stored in MongoDB.

## Setup

### 1. Install
```bash
npm install
```

### 2. Create `.env`
```bash
cp .env.example .env
```
Fill in:
```
MONGODB_URI=mongodb+srv://<user>:<password>@cluster.mongodb.net/bucketlist
SESSION_SECRET=any_long_random_string_you_choose
PORT=3000
```
> Get a free MongoDB URI from https://www.mongodb.com/atlas

### 3. Run
```bash
node server.js
```
Open http://localhost:3000

## How auth works
- Login creates a **server-side session** saved in MongoDB (`sessions` collection)
- A **cookie** (httpOnly) is sent to the browser — no tokens stored in localStorage
- On page reload, the server checks the cookie → `/api/auth/me` returns the logged-in user
- Sessions last 7 days

## API
| Method | Route | Auth | Description |
|--------|-------|------|-------------|
| GET | `/api/auth/me` | — | Check current session |
| GET | `/api/auth/check-username/:name` | — | Check username availability |
| POST | `/api/auth/signup` | — | Create account |
| POST | `/api/auth/signin` | — | Sign in |
| POST | `/api/auth/signout` | — | Destroy session |
| GET | `/api/items` | ✅ | Get items |
| POST | `/api/items` | ✅ | Add items |
| PATCH | `/api/items/:id` | ✅ | Toggle done |
| DELETE | `/api/items/:id` | ✅ | Delete item |
