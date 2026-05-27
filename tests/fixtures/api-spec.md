# API Specification

## Authentication

#### `GET /api/v1/users`

Returns a list of all users. Requires admin privileges.

#### `POST /api/v1/login`

Authenticates a user and returns a JWT token.

#### `DELETE /api/v1/sessions`

Invalidates the current user session.

## Resources

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/v1/login` | Login form |
| POST | `/api/v1/resources` | Create a new resource |
| PUT | `/api/v1/resources/{id}` | Update an existing resource |

## Admin Endpoints

| Endpoint | Methods | Auth |
|----------|---------|------|
| `/api/v1/admin` | POST | admin |
| `/api/v1/admin/settings` | GET | admin |

## Monitoring

| Endpoint | Methods | Auth |
|----------|---------|------|
| `/api/v1/health` | * | none |
