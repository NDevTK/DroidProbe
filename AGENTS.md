# DroidProbe Engineering & Agent Rules

## 1. No Backwards Compatibility Ever
- **Never preserve backwards compatibility** for internal data models, serialized cache formats, Room schemas, method signatures, or extractor outputs.
- When a data model, database schema, or internal API should be cleaner, **change it directly in one shot**, delete obsolete entities/fields/overloads, bump `ANALYSIS_VERSION` / Room DB version, and update every call site and test immediately.
- Never add deprecated aliases, legacy fallback fields, dual-format parsers, or dead compatibility tables.

## 2. Proper Static Analysis Over Hacks
- **No instruction-window proximity guesses** where CFG dataflow or register taint tracking belongs (e.g., use CFG predecessor/successor reaching-definitions and forward taint propagation instead of fixed `±N` instruction linear scans).
- **No undifferentiated class-reference bags or Cartesian products**: trace actual data/call flow (e.g., `Intent`/`Uri` parameter passing along a directed call graph, `UriMatcher` match-code branch scoping, `File` storage-root matching).
- **Model concepts with distinct types**: never overload one field with two unrelated concepts (e.g., keep ContentProvider `content://` URIs separate from Deep-Link URIs, and model dynamic `@Url` endpoints explicitly rather than synthesizing fake path strings).
- **Never treat libraries differently — it is all just bytecode**: never skip, deprioritize, exclude, or special-case DEX classes as "libraries", "third-party", or "unrelated" (whether via package-prefix blocklists like `isFrameworkClass`, app-package namespace filters, or hardcoded library pattern-matching heuristics). If the analyzer cannot trace a bundled library through its bytecode cleanly and fast, that is a flaw in handling any large app and must be fixed in the core analysis algorithm (sound demand-driven summaries, reachability indexing, and memoization applied uniformly to all DEX bytecode). Only true Android OS / JDK bootclasspath APIs absent from the APK's DEX (`classType !in classIndex`) belong in runtime semantic models; everything defined in DEX—including GMS, AndroidX, Kotlin stdlib/coroutines, and any bundled library—is in-scope bytecode and must be traced identically.
- **No arbitrary depth, hop, or visited-count caps**: use uncapped BFS / monotone worklist convergence bounded by cycle/visited sets rather than truncating call graphs or dataflow at arbitrary `MAX_DEPTH` / `hops < N` limits.
- **Support split APKs**: analyze all APKs belonging to a package (`sourceDir` + `splitSourceDirs`), not just `base.apk`.

## 3. Clean Layer Boundaries & Persistence
- **No dead schema**: every Room entity and DAO query must be actively used. Store compact projections for cross-app queries instead of deserializing every app's full analysis blob.
- **Process-death resilience**: child ViewModels must load cached analysis from persistence (`AnalysisRepository.loadCachedDex`/`loadCachedManifest`), never relying solely on an in-memory map.
- **No side effects or domain heuristics in Composables**: keep `PackageManager`, hashing, I/O, and analysis matching logic in repositories/ViewModels, never inside `@Composable` functions.
- **Type-safe Android API usage**: inspect `Cursor.getType(i)` instead of catching `getString` exceptions; use `setDataAndType` when setting both URI and MIME type; guard cross-process Binder/Bundle calls cleanly.

## 4. Observability & Public APK Data
- **No silent `catch (_: Exception)` blocks**: log unexpected failures with context (or propagate them) rather than silently swallowing errors.
- **APK-embedded API keys are public information**: static analysis extracts public client keys/config from APKs (`DEX`, `resources.arsc`, `AndroidManifest.xml`) to inspect API surfaces. Never treat APK-extracted keys as private repository secrets to redact or delete.
