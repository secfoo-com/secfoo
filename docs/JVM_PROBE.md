# JVM Runtime Probe (`-javaagent`)

The JVM probe (`jvm/secfoo-agent`) instruments Java, Kotlin, and Scala
applications running on Java 8+ (including Java 21 virtual threads) using
`java.lang.instrument` and shaded ASM (`com.secfoo.probe.shaded.asm`), without
requiring application code changes.

## Usage

```sh
JAVA_TOOL_OPTIONS="-javaagent:/opt/secfoo/probe/jvm/secfoo-agent.jar" java -jar app.jar
```

By default the agent is completely inert unless `SECFOO_SENSOR=1` is set
(Rule 0): no class transformer, background thread, file, or socket is created.

## Building

```sh
cd jvm/secfoo-agent
mvn -B test package
```

This builds `jvm/secfoo-agent/target/secfoo-agent.jar` with ASM relocated under
`com.secfoo.probe.shaded.asm` so it does not conflict with application or APM
agent dependencies.

## Capabilities

- **Watched method hits (`#52` / `#53`):** Matches Maven watchlist symbols
  (`pkg.Class#method`, inner classes `$`, constructors `<init>`, Kotlin `*Kt`,
  Scala `$`) and injects a lock-free entry counter (`LongAdder`) plus a
  first-hit trimmed `file:line` stack sample. Watchlist updates reload via
  `Instrumentation.retransformClasses`.
- **Package inventory (`#68`):** Extracts Maven coordinates from
  `META-INF/maven/**/pom.properties` across standard JARs, Spring Boot fat JARs
  (`BOOT-INF/lib/*.jar`, including `nested:` URLs), and WAR archives
  (`WEB-INF/lib/*.jar`), marking relocated/uber-jar packages as `shaded`.
- **Route & auth attribution (`#69`):** Reflectively hooks `javax.servlet` and
  `jakarta.servlet` `HttpServlet.service`, Spring MVC
  `HandlerMapping.bestMatchingPattern`, Spring WebFlux `DispatcherHandler` /
  `InvocableHandlerMethod`, and JAX-RS `@Path` endpoints. Context is held per
  thread in `ThreadLocal` (compatible with platform threads and Java 21 virtual
  threads). Argument values, query strings, request bodies, and credentials are
  never read or sent.
- **Agent coexistence:** Uses resource-based bytecode class hierarchy resolution
  in `SafeClassWriter` instead of `Class.forName`, avoiding eager class loading
  and initialization order changes alongside other `-javaagent` tools.

## Conformance & Overhead

Verified against the `#73` conformance kit (`secfoo sensor conformance`) on
pure-JDK, embedded Jetty Jakarta Servlet (`examples/servlet-sample`), and
Spring Boot 3 (`examples/spring-boot-sample`) applications:

| Target | Checks | Marginal call overhead | Startup/exit delta |
|---|---:|---:|---:|
| Pure JDK conformance app | 6/6 pass | 0.49 µs/call (budget 50 µs) | 0.25 s (budget 5 s) |
| Jetty Servlet sample | 6/6 pass | 0.36 µs/call | 0.39 s |
| Spring Boot 3 sample | 6/6 pass | 0.32 µs/call | 0.19 s |
