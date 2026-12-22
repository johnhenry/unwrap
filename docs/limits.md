# Limits

## Secrets

- **`redact` and `scan` cannot recognise every secret.** [What they look for](redact-and-scan.md).
- An ordinary word after `passwd`, or on the line below a name without a colon, is left alone.

## Reading

- **A reading is a best guess.** Short values fit several formats: `1700000000` is a timestamp, a number and valid hex. The others are in `alts`.
- Protobuf without its schema is a guess, and is labelled as one.
- `analyze` opens 120 values (`maxNodes`) and 7 layers deep, and marks a layer that holds more as `truncated`.
- Text over 4 million characters is described as text and not examined further. Compressed data is not opened past 16 MB, which also stops decompression bombs.
- Encrypted values (JWE, `v*.local` PASETO tokens) are named, not decrypted.

## Editing

- Certificates, images and other binary layers can be read but not edited. Neither can anything inside them.
- A rebuilt gzip layer holds the same data, but not the same compressed bytes.

## Checking

- `verifyJwt` checks a signature, not dates, issuer or audience.
- `verifyChain` checks signatures, dates and host name, not whether your system trusts the root, and not revocation.

## Program-wide settings

`setFormats`, `setSchemas`, `addDetector` and `addByteDetector` change the whole program. Two parts of one program cannot use different formats.
