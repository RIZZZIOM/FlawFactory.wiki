
# Overview

**Module Name:** `path_traversal`  
**Requires Sink:** Filesystem

*Path Traversal (also known as Directory Traversal or Dot-Dot-Slash attack) is a vulnerability that allows attackers to access files outside of the intended directory. By manipulating file path inputs with sequences like `../`, attackers can read arbitrary files from the server's filesystem.*

FlawFactory's path traversal module creates real path traversal vulnerabilities by reading files from a temporary filesystem based on user-supplied paths.

### Supported Placements

| Placement        | Description         | Example Request                              |
| ---------------- | ------------------- | -------------------------------------------- |
| `query_param`    | URL query string    | `GET /download?file=report.txt`              |
| `path_param`     | URL path segment    | `GET /files/report.txt`                      |
| `form_field`     | POST form data      | `POST /upload` with `path=docs/file.txt`     |
| `json_field`     | JSON body field     | `POST /api/read` with `{"file": "data.txt"}` |
| `multipart-form` | Multipart form data | File upload with path field                  |

### Default Sensitive Files

FlawFactory automatically creates these files in the temporary filesystem:

| Path | Content |
|------|---------|
| `etc/passwd` | Simulated Unix passwd file |
| `etc/shadow` | Simulated Unix shadow file |
| `app/config.ini` | Database credentials, API keys |
| `app/.env` | Environment variables |
| `var/log/app.log` | Application logs |

You can add more files using the `files` section in your config.

# Configuration Options

### `base_path` (string)

The base directory that file paths are relative to. This simulates a restricted directory that attackers try to escape from.

```yaml
base_path: "documents"    # Files resolve from temp/documents/
base_path: "uploads"      # Files resolve from temp/uploads/
base_path: ""             # Files resolve from temp root
```


> **Default:** `""` (empty - uses temp directory root)

### `filter` (string)

Intentionally weak path filtering. These represent flawed protection mechanisms.

| Value           | Description               | What It Removes       | Bypass Method                     |
| --------------- | ------------------------- | --------------------- | --------------------------------- |
| `none`          | No filtering              | Nothing               | N/A                               |
| `basic_dots`    | Removes `../` sequences   | `../`                 | Encoded dots, nested sequences    |
| `basic_slashes` | Normalizes slashes        | `\\`, `//`            | Dot sequences still work          |
| `null_byte`     | Removes null bytes        | `\x00`                | Historic bypass, other techniques |
| `url_decode`    | Decodes URL-encoded chars | Decodes `.`, `/`, `\` | Double encoding                   |

> **Default:** `none`

### `append_extension` (string)

Appends a file extension to the path. This simulates applications that automatically add extensions.

```yaml
append_extension: ".txt"   # User input + ".txt"
append_extension: ".log"   # User input + ".log"
```

> **Default:** `""` (no extension appended)

# Configuration Examples

### Basic Path Traversal

```yaml
app:
  name: "Path Traversal Lab 1"
  port: 8081

endpoints:
  - path: /download
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: query_param
        param: file
        config:
          base_path: "documents"
          filter: none
```

### With Custom Files

```yaml
app:
  name: "Path Traversal Lab 2"
  port: 8082

files:
  - path: "documents/public/readme.txt"
    content: "This is a public file."
  
  - path: "documents/private/secrets.txt"
    content: |
      API_KEY=sk_live_12345
      DB_PASSWORD=supersecret
  
  - path: "config/database.yml"
    content: |
      production:
        host: db.internal
        password: prod_password_123

endpoints:
  - path: /files
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: query_param
        param: name
        config:
          base_path: "documents/public"
          filter: none
```

### Path Parameter Based

```yaml
app:
  name: "Path Traversal Lab 3"
  port: 8083

endpoints:
  - path: /file/{filename}
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: path_param
        param: filename
        config:
          base_path: "uploads"
          filter: none
```

### With Extension Enforcement

```yaml
app:
  name: "Path Traversal Lab 4"
  port: 8084

endpoints:
  - path: /logs
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: query_param
        param: name
        config:
          base_path: "var/log"
          filter: none
          append_extension: ".log"
```

This appends `.log` to all paths, but can be bypassed with null bytes (historically) or by including the path in the traversal.

### With Basic Dots Filter (Bypassable)

```yaml
app:
  name: "Path Traversal Lab 5"
  port: 8085

endpoints:
  - path: /secure/files
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: query_param
        param: path
        config:
          base_path: "documents"
          filter: basic_dots
```

The `basic_dots` filter removes `..` but can be bypassed with:
- URL encoding: `%2e%2e/`
- Nested sequences: `....//` (becomes `../` after filter)

```
....//....//etc/passwd  →  ../../etc/passwd (after filter)
..%2f..%2f/etc/passwd   →  ../../etc/passwd (URL decoded after filter)
```

### Form Field Input

```yaml
app:
  name: "Path Traversal Lab 6"
  port: 8086

endpoints:
  - path: /api/read
    method: POST
    vulnerabilities:
      - type: path_traversal
        placement: form_field
        param: filepath
        config:
          base_path: "data"
          filter: none
```

### JSON Body Input

```yaml
app:
  name: "Path Traversal Lab 7"
  port: 8087

endpoints:
  - path: /api/document
    method: POST
    vulnerabilities:
      - type: path_traversal
        placement: json_field
        param: document.path
        config:
          base_path: "documents"
          filter: none
```

### Multiple Placements

```yaml
app:
  name: "Path Traversal All Placements"
  port: 8080

files:
  - path: "secret/flag.txt"
    content: "FLAG{path_traversal_successful}"

endpoints:
  # Query parameter
  - path: /files/query
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: query_param
        param: file
        config:
          base_path: "public"

  # Path parameter
  - path: /files/path/{file}
    method: GET
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: path_param
        param: file
        config:
          base_path: "public"

  # Form field
  - path: /files/form
    method: POST
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: form_field
        param: file
        config:
          base_path: "public"

  # JSON field
  - path: /files/json
    method: POST
    response_type: text
    vulnerabilities:
      - type: path_traversal
        placement: json_field
        param: file
        config:
          base_path: "public"
```

---