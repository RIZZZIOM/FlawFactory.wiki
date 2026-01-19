
# Overview

**Module Name:** `insecure_deserialization`  
**Requires Sink:** None (emulated)  

*Insecure Deserialization occurs when applications deserialize data from untrusted sources without proper validation. Attackers can craft malicious serialized objects that, when deserialized, execute arbitrary code, manipulate application logic, or cause denial of service.*

FlawFactory's insecure deserialization module emulates deserialization behavior for multiple serialization formats (Java, PHP, Python Pickle, .NET). It doesn't actually deserialize the payloads but mimics how vulnerable applications would respond to such payloads.

### Supported Placements

| Placement     | Description               | Example Request                        |
| ------------- | ------------------------- | -------------------------------------- |
| `query_param` | URL query string (base64) | `GET /api?data=rO0AB...`               |
| `path_param`  | URL path segment          | `GET /load/rO0AB...`                   |
| `form_field`  | POST form data            | `POST /process` with `object=rO0AB...` |
| `json_field`  | JSON body field           | `POST /api` with `{"payload": "..."}`  |
| `header`      | HTTP header               | `X-Serialized-Object: rO0AB...`        |
| `cookie`      | Cookie value              | `Cookie: session=rO0AB...`             |

# Configuration Options

### `format` (string)

This is used to define the serialization format to emulate.

| Value    | Description             | Signature Detection                |
| -------- | ----------------------- | ---------------------------------- |
| `java`   | Java serialized objects | `rO0AB` (base64) or `0xaced` (hex) |
| `php`    | PHP serialized data     | `O:`, `a:`, `s:` prefixes          |
| `pickle` | Python pickle           | Various pickle opcodes             |
| `dotnet` | .NET BinaryFormatter    | AAEAAAD prefix                     |

> **Default:** `java`

### `gadget_chain` (string) - For Java format

Specific gadget chain to emulate.

| Value | Description |
|-------|-------------|
| `commons-collections` | Apache Commons Collections |
| `spring` | Spring Framework |
| `jboss` | JBoss/WildFly |
| `custom` | Generic custom gadget |

### `show_errors` (boolean)

Whether to return detailed error messages about deserialization failures.

**Default:** `true`

### `success_message` (string)

Custom message to return when "successful" deserialization occurs.

**Default:** Format-specific default message

### `emulate_rce` (boolean)

When true, includes RCE-related information in responses to simulate vulnerable behavior.

**Default:** `false`

# Format Signatures

The module detects serialization formats based on these signatures:

### Java

```
Base64: rO0AB...
Hex/Binary: AC ED 00 05
Magic: 0xACED (stream magic), 0x0005 (version)
```

### PHP

```
Object: O:<length>:"<classname>":<props>:{...}
Array: a:<count>:{...}
String: s:<length>:"<value>";
Integer: i:<value>;
```

### Python Pickle

```
Protocol 0: Mark '(' and various text opcodes
Protocol 2+: 0x80 header byte
Contains: cos, system, subprocess patterns
```

### .NET

```
BinaryFormatter: AAEAAAD...
ObjectStateFormatter: /w...
TypeConfuseDelegate patterns
```

# Configuration Examples

### Basic Java Deserialization

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /api/deserialize
    method: POST
    vulnerabilities:
      - type: insecure_deserialization
        placement: form_field
        param: data
        config:
          format: java
```

Request: `POST /api/deserialize` with `data=rO0ABXNy...` (Java serialized)

```json
{
  "status": "processed",
  "format": "java",
  "detected": true,
  "message": "Java serialized object detected and processed",
  "details": {
    "signature": "rO0AB",
    "stream_magic": "ACED0005"
  }
}
```

### Java with Gadget Chain Emulation

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /api/object
    method: POST
    vulnerabilities:
      - type: insecure_deserialization
        placement: json_field
        param: serialized_object
        config:
          format: java
          gadget_chain: commons-collections
          emulate_rce: true
```

Request: `POST /api/object` with Commons Collections payload

```json
{
  "status": "processed",
  "format": "java",
  "detected": true,
  "gadget_chain": "commons-collections",
  "message": "Known gadget chain pattern detected",
  "rce_possible": true
}
```

### PHP Deserialization

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /process.php
    method: POST
    vulnerabilities:
      - type: insecure_deserialization
        placement: form_field
        param: obj
        config:
          format: php
          show_errors: true
```

Request: `POST /process.php` with `obj=O:8:"stdClass":0:{}`

```json
{
  "status": "processed",
  "format": "php",
  "detected": true,
  "message": "PHP serialized data processed",
  "details": {
    "type": "object",
    "class": "stdClass"
  }
}
```

### Python Pickle via Cookie

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /dashboard
    method: GET
    vulnerabilities:
      - type: insecure_deserialization
        placement: cookie
        param: session
        config:
          format: pickle
          emulate_rce: true
```

Request: `POST /python/load` with pickle payload

```json
{
  "status": "processed",
  "format": "pickle",
  "detected": true,
  "message": "Pickle data deserialized",
  "rce_emulated": true,
  "warning": "Arbitrary code execution possible"
}
```

### .NET Deserialization

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /api/viewstate
    method: POST
    vulnerabilities:
      - type: insecure_deserialization
        placement: form_field
        param: __VIEWSTATE
        config:
          format: dotnet
```

### Path Parameter (Base64 Encoded)

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /load/{data}
    method: GET
    vulnerabilities:
      - type: insecure_deserialization
        placement: path_param
        param: data
        config:
          format: java
```

### Header-Based Deserialization

```yaml
app:
  name: "Deserialization Lab"
  port: 8080

endpoints:
  - path: /api/sync
    method: POST
    vulnerabilities:
      - type: insecure_deserialization
        placement: header
        param: X-Object-Data
        config:
          format: java
          gadget_chain: spring
```

---