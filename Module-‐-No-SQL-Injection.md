
# Overview

**Module Name:** `nosql_injection`  
**Requires Sink:** None (Emulated)

*NoSQL Injection is a vulnerability class affecting NoSQL databases like MongoDB and Redis. Unlike traditional SQL injection, NoSQL injection exploits the query syntax and operators specific to NoSQL databases, often through JSON-based queries.*

FlawFactory's NoSQL injection module **emulates** MongoDB and Redis behavior, detecting injection patterns and simulating vulnerable query processing without requiring actual database instances.

### Supported Placements

| Placement     | Description      | Example Request                            |
| ------------- | ---------------- | ------------------------------------------ |
| `query_param` | URL query string | `GET /users?filter={"$ne":""}`             |
| `path_param`  | URL path segment | `GET /user/admin`                          |
| `form_field`  | POST form data   | `POST /login` with `username=admin`        |
| `json_field`  | JSON body field  | `POST /api/users` with `{"filter": {...}}` |
| `header`      | HTTP header      | `X-Query: {...}`                           |
| `cookie`      | Cookie value     | `Cookie: query={...}`                      |

# Configuration Options

### `database` (string)

The NoSQL database type to emulate.

| Value | Description |
|-------|-------------|
| `mongodb` / `mongo` | Emulate MongoDB query processing |
| `redis` | Emulate Redis command processing |

> **Default:** `mongodb`

### `collection` (string) - MongoDB specific

The collection name for context in query simulation.

> **Default:** `"users"`

### `operation` (string)

The database operation to emulate.

**1. MONGODB SPECIFIC**

| Value | Description |
| ----- | ----------- |
| `find` | Find multiple documents |
| `findOne` | Find single document |
| `aggregate` | Aggregation pipeline |
| `update` / `updateOne` / `updateMany` | Update documents |
| `delete` / `deleteOne` / `deleteMany` | Delete documents |
| `insert` / `insertOne` | Insert documents |

> **Default:** `"find"`

**2. REDIS SPECIFIC**

| Value | Description |
| ----- | ----------- |
| `get` | Retrieve value by key |
| `set` | Set value for key |
| `hget` | Get field from hash |
| `hgetall` | Get all fields from hash |
| `lpush` / `rpush` | Push to list (left/right) |
| `lrange` | Get range from list |
| `smembers` | Get all set members |
| `zadd` / `zrange` | Sorted set operations |
| `exists` | Check if key exists |
| `del` | Delete key |
| `incr` / `decr` | Increment/decrement value |
| `ttl` | Get time-to-live |
| `ping` | Test connection |
| `info` | Server information |

> **Default:** `"get"`

**Note:** Dangerous commands like `keys *`, `config`, `eval`, `flushall`, etc. are detected as **injection patterns** rather than normal operations. They will trigger injection detection when found in user input.

### `query_template` (string)

Query template with `{input}` placeholder for user input.

```yaml
query_template: '{"username": "{input}"}'
```

> **Default:** `""` (input used directly)

### `show_errors` (boolean)

Whether to include detailed error messages in responses.

> **Default:** `true`

# Configuration Examples - MongoDB

### Basic MongoDB Injection

```yaml
app:
  name: "NoSQL Injection Lab 1"
  port: 8081

endpoints:
  - path: /api/users
    method: GET
    vulnerabilities:
      - type: nosql_injection
        placement: query_param
        param: filter
        config:
          database: mongodb
          collection: users
          operation: find
          show_errors: true
```

### Login Authentication Bypass

```yaml
app:
  name: "NoSQL Injection Lab 2"
  port: 8082

endpoints:
  - path: /login
    method: POST
    vulnerabilities:
      - type: nosql_injection
        placement: json_field
        param: username
        config:
          database: mongodb
          collection: users
          operation: findOne
          query_template: '{"username": "{input}", "password": "anything"}'
```

### With Query Template

```yaml
app:
  name: "NoSQL Injection Lab 3"
  port: 8083

endpoints:
  - path: /api/search
    method: GET
    vulnerabilities:
      - type: nosql_injection
        placement: query_param
        param: q
        config:
          database: mongodb
          collection: products
          operation: find
          query_template: '{"name": {"$regex": "{input}"}}'
```

### Aggregation Pipeline

```yaml
app:
  name: "NoSQL Injection Lab 4"
  port: 8084

endpoints:
  - path: /api/stats
    method: POST
    vulnerabilities:
      - type: nosql_injection
        placement: json_field
        param: pipeline
        config:
          database: mongodb
          collection: orders
          operation: aggregate
```

### JSON Body Input

```yaml
app:
  name: "NoSQL Injection Lab 5"
  port: 8085

endpoints:
  - path: /api/query
    method: POST
    vulnerabilities:
      - type: nosql_injection
        placement: json_field
        param: query
        config:
          database: mongodb
          collection: users
          operation: find
```

# Configuration Examples - Redis

### Basic Redis Key Injection

```yaml
app:
  name: "Redis Injection Lab 1"
  port: 8086

endpoints:
  - path: /cache/get
    method: GET
    vulnerabilities:
      - type: nosql_injection
        placement: query_param
        param: key
        config:
          database: redis
          operation: get
          show_errors: true
```

### Redis Hash Field Injection

```yaml
app:
  name: "Redis Injection Lab 2"
  port: 8087

endpoints:
  - path: /user/profile
    method: GET
    vulnerabilities:
      - type: nosql_injection
        placement: query_param
        param: field
        config:
          database: redis
          operation: hget
```

### Redis Session Store

```yaml
app:
  name: "Redis Injection Lab 3"
  port: 8088

endpoints:
  - path: /session
    method: GET
    vulnerabilities:
      - type: nosql_injection
        placement: cookie
        param: session_id
        config:
          database: redis
          operation: get
```

### Redis Key Pattern Enumeration

```yaml
app:
  name: "Redis Injection Lab 4"
  port: 8089

endpoints:
  - path: /cache/search
    method: GET
    vulnerabilities:
      - type: nosql_injection
        placement: query_param
        param: pattern
        config:
          database: redis
          operation: keys
```

# MongoDB Injection Patterns

### Operator Injection

```json
// Normal query
{"username": "admin"}

// Injected - Authentication bypass
{"username": {"$ne": ""}}
{"username": {"$gt": ""}}
{"password": {"$ne": ""}}

// Returns all documents where username is not empty
```

upon successful injection, a response similar to below will be generated:

```json
{
  "database": "mongodb",
  "operation": "find",
  "query": {"username": {"$ne": ""}},
  "injection_type": "operator_ne",
  "exploitable": true,
  "warning": "MongoDB operator_ne injection detected",
  "results": [
    {"_id": "1", "username": "admin", "role": "administrator"},
    {"_id": "2", "username": "user", "role": "user"}
  ],
  "count": 2
}
```


**Comparison Operators**

| Operator  | Meaning            | Attack Use               |
| --------- | ------------------ | ------------------------ |
| `$ne`     | Not equal          | Auth bypass, always true |
| `$gt`     | Greater than       | String comparison bypass |
| `$gte`    | Greater or equal   | String comparison bypass |
| `$lt`     | Less than          | String comparison bypass |
| `$in`     | In array           | Multiple value matching  |
| `$nin`    | Not in array       | Exclusion bypass         |
| `$exists` | Field exists       | Schema enumeration       |
| `$regex`  | Regular expression | Pattern matching         |
**Logical Operators**

```json
// $or injection - bypasses AND conditions
{"$or": [{"username": "admin"}, {"password": {"$ne": ""}}]}

// $and injection
{"$and": [{"role": "admin"}, {"active": true}]}
```

### JavaScript Injection (`$where`)

```json
// $where allows JavaScript execution
{"$where": "this.username == 'admin'"}

// Malicious $where
{"$where": "sleep(5000)"}
{"$where": "this.password.match(/^a/)"}
```

Upon successful injection, a response similar to below will be generated:

```json
{
  "database": "mongodb",
  "operation": "find",
  "query": {"$where": "sleep(5000)"},
  "injection_type": "javascript_injection",
  "exploitable": true,
  "warning": "MongoDB javascript_injection injection detected",
  "results": []
}
```

# Redis Injection Patterns

### Command Injection

```
// Normal key access
GET user:1

// Injected commands
GET user:1\r\nKEYS *\r\n
GET user:1\r\nCONFIG GET *\r\n
```

Upon successful injection, a response similar to below will be generated:

```json
{
  "database": "redis",
  "operation": "get",
  "executed_command": "GET user:1",
  "injection_type": "command_injection",
  "exploitable": true,
  "results": [{"key": "user:1", "value": "..."}]
}
```

### Pattern Exploitation

```
// Key enumeration
KEYS *
KEYS user:*
KEYS session:*

// Data access
GET session:admin
HGETALL user:1
```

Upon successful injection, a response similar to below will be generated:

```json
{
  "database": "redis",
  "operation": "keys",
  "executed_command": "KEYS *",
  "injection_type": "pattern_enumeration",
  "exploitable": true,
  "results": [
    "session:admin",
    "session:user123",
    "config:database",
    "user:1",
    "user:2"
  ]
}
```

# Emulated Data

The module returns simulated "sensitive" data when injection is successful:

### MongoDB Users Collection

```json
[
  {
    "_id": "1",
    "username": "admin",
    "email": "admin@company.com",
    "role": "administrator",
    "password_hash": "$2b$10$..."
  },
  {
    "_id": "2",
    "username": "john.doe",
    "email": "john@company.com",
    "role": "user"
  }
]
```

### Redis Session Data

```json
{
  "session:admin": {"user": "admin", "role": "admin", "token": "eyJhbGc..."},
  "session:user123": {"user": "john", "role": "user", "token": "eyJzdWI..."},
  "config:database": {"host": "localhost", "password": "secret"},
  "user:1": {"name": "admin", "email": "admin@company.com"},
  "user:2": {"name": "john", "email": "john@company.com"}
}
```

# Detected Injection Types

| **Type**               | **Database** | **Description**            | **Example**         |
| ---------------------- | ------------ | -------------------------- | ------------------- |
| `operator_ne`          | MongoDB      | `$ne` operator injection   | `{"$ne": ""}`       |
| `operator_gt`          | MongoDB      | `$gt` operator injection   | `{"$gt": ""}`       |
| `operator_regex`       | MongoDB      | `$regex` operator          | `{"$regex": ".*"}`  |
| `operator_or`          | MongoDB      | `$or` logical injection    | `{"$or": [...]}`    |
| `javascript_injection` | MongoDB      | `$where`/`$function`       | `{"$where": "..."}` |
| `command_injection`    | Redis        | Command injection via CRLF | `key\r\nKEYS *`     |
| `pattern_enumeration`  | Redis        | Key pattern exploitation   | `KEYS *`            |
| `lua_injection`        | Redis        | Lua script execution       | `EVAL "..." 0`      |
| `config_exposure`      | Redis        | Configuration access       | `CONFIG GET *`      |

---