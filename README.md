# Secure Login System

A beginner-friendly secure login web application built using Node.js, Express, SQLite (sql.js), bcrypt and Joi.

## Features
- User registration and login
- Password hashing with bcrypt (12 salt rounds)
- Input validation with Joi
- Parameterized SQL queries to prevent SQL injection
- Session management and logout
- HTTP security headers using Helmet
- Login and registration rate limiting
- Environment-based session secret
- SQLite database persistence

## Setup
1. Install Node.js.
2. Open this folder in VS Code.
3. Run `npm install`.
4. Copy `.env.example` to `.env` and set a long random `SESSION_SECRET`.
5. Run `npm start`.
6. Open http://localhost:3000

## Test
1. Register a new account.
2. Log in using the same email and password.
3. Confirm the dashboard opens.
4. Click Logout and confirm the login page appears.
5. Try an invalid email or a password shorter than 8 characters.

## Security notes
This project is for a learning/demo environment. The default session secret is only a development fallback; set a strong secret in `.env` before use. For public production deployment, use HTTPS, a persistent production session store, CSRF protection, secure deployment configuration, and reviewed dependency versions. Two-factor authentication is optional and is not implemented in this version.
