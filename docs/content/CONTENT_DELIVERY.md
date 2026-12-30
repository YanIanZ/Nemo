# Content delivery

Use only approved files. Configure exact cache keys and immutable asset revisions. Stage assets outside served paths, verify SHA-256, atomically rename files, then signal SIGHUP. Validate ETag and Range on the new revision. Retain the previous verified configuration and files for rollback. A missing or changed disk asset may return 503. Avoid replacing a file under an in-flight immutable key.

See [limits](../CONFIGURATION.md), [invalidation](../CACHE_INVALIDATION.md) and [catalog policy](CATALOG_COMPATIBILITY.md). Authentication and cookie-bearing responses must bypass edge caching. Custom item registry, delta delivery and publication are disabled by default.
