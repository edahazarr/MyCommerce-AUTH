# MyCommerce AUTH

Authentication and authorization service for the MyCommerce e-commerce platform.

## Overview

MyCommerce-AUTH is an independent ASP.NET Core authentication service responsible for user registration, login, JWT issuance, refresh token rotation, logout, and authenticated user verification.

## Tech Stack

- ASP.NET Core / C#
- ASP.NET Core Identity
- PostgreSQL
- Entity Framework Core
- JWT Bearer Authentication
- Docker Compose

## Features

- User registration
- User login
- Password hashing through ASP.NET Core Identity
- JWT access tokens
- Rotating refresh tokens
- Logout and refresh token invalidation
- Current user verification
- Role claims for authorization

## Architecture

MyCommerce-AUTH is a separate service from MyCommerce-API.

After successful authentication, the client receives credentials for authenticated API requests.

The product API validates access tokens and enforces authorization for protected operations.

## Local Setup

### Requirements

- Compatible .NET SDK
- Docker Desktop / Docker Compose
- Development configuration and secure JWT signing key

### Start Database

From the repository root:

```bash
docker compose up -d
```

### Start AUTH API

```bash
cd MyCommerce.Auth.API
dotnet run --urls http://localhost:5160
```

## Main Authentication Operations

- Register
- Login
- Refresh token
- Logout
- Current authenticated user

Refer to the API's available endpoint documentation for exact request and response schemas.

## Security Notes

- Passwords must not be stored in plaintext.
- JWT signing keys must not be committed to GitHub.
- Refresh tokens should be rotated and invalidated according to the service's authentication logic.
- Role-based authorization must be enforced by the backend consuming the JWT.

## Related Projects

- MyCommerce-API
- MyCommerce-UI

## Project Status

Educational authentication service demonstrating ASP.NET Core Identity, JWT, refresh token management, and role-based access control.
