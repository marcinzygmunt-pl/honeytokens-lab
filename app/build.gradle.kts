plugins {
    id("io.micronaut.application") version "5.1.0"
}

version = "0.1"
group = "demo"

repositories {
    mavenCentral()
}

dependencies {
    annotationProcessor("io.micronaut.data:micronaut-data-processor")
    annotationProcessor("io.micronaut:micronaut-http-validation")
    annotationProcessor("io.micronaut.security:micronaut-security-annotations")
    annotationProcessor("io.micronaut.serde:micronaut-serde-processor")
    annotationProcessor("io.micronaut.validation:micronaut-validation-processor")

    implementation("com.google.crypto.tink:tink:1.24.0")
    implementation("io.micrometer:context-propagation")
    implementation("io.micronaut.data:micronaut-data-r2dbc")
    implementation("io.micronaut.flyway:micronaut-flyway")
    implementation("io.micronaut:micronaut-management")
    implementation("io.micronaut.micrometer:micronaut-micrometer-core")
    implementation("io.micronaut.micrometer:micronaut-micrometer-registry-prometheus")
    implementation("io.micronaut.reactor:micronaut-reactor")
    implementation("io.micronaut.security:micronaut-security-jwt")
    implementation("io.micronaut.serde:micronaut-serde-jackson")
    implementation("io.micronaut.sql:micronaut-jdbc-hikari")
    implementation("io.micronaut.validation:micronaut-validation")
    implementation("jakarta.validation:jakarta.validation-api")

    runtimeOnly("ch.qos.logback:logback-classic")
    runtimeOnly("org.flywaydb:flyway-database-postgresql")
    runtimeOnly("org.postgresql:postgresql")
    runtimeOnly("org.postgresql:r2dbc-postgresql")
    runtimeOnly("io.r2dbc:r2dbc-pool")
    runtimeOnly("org.yaml:snakeyaml")

    testImplementation("io.micronaut:micronaut-http-client")
    testImplementation("ch.qos.logback:logback-classic")
    testImplementation("org.testcontainers:testcontainers-postgresql")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

application {
    mainClass = "demo.secure.Application"
}

java {
    sourceCompatibility = JavaVersion.VERSION_25
    targetCompatibility = JavaVersion.VERSION_25
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:deprecation")
}

fun keysetTask(name: String, summary: String, toolArgs: () -> List<String>) = tasks.register<JavaExec>(name) {
    group = "crypto"
    description = summary
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass = "demo.secure.crypto.KeysetTool"
    jvmArgs("-Dstdout.encoding=UTF-8")
    argumentProviders.add(CommandLineArgumentProvider { toolArgs() })
}

val generateKeys = keysetTask("generateKeys", "Creates missing keysets in keys/") {
    listOf("generate", "keys")
}

keysetTask("addAeadKey", "Rotation, stage 1: a new AEAD key as secondary") {
    listOf("add-aead", "keys")
}

val keyId = providers.gradleProperty("keyId")
keysetTask("promoteAeadKey", "Rotation, stage 2: -PkeyId=<id> becomes the primary key") {
    listOf("promote-aead", "keys", keyId.orNull ?: throw GradleException("Provide the key ID: -PkeyId=<id>"))
}

keysetTask("disableAeadKey", "After re-encryption: disables the old key -PkeyId=<id>") {
    listOf("disable-aead", "keys", keyId.orNull ?: throw GradleException("Provide the key ID: -PkeyId=<id>"))
}

keysetTask("enableAeadKey", "Enables a disabled key -PkeyId=<id>, e.g. to restore a backup") {
    listOf("enable-aead", "keys", keyId.orNull ?: throw GradleException("Provide the key ID: -PkeyId=<id>"))
}

tasks.named("run") {
    mustRunAfter(generateKeys)
}

micronaut {
    runtime("netty")
    testRuntime("junit5")
    processing {
        incremental(true)
        annotations("demo.secure.*")
    }
}

// Trap records: needs a running database and the keysets. The list goes to keys/ (in .gitignore).
val trapCount = providers.gradleProperty("count")
val trapsWithLure = providers.gradleProperty("ai")
tasks.register<JavaExec>("seedTraps") {
    group = "detect"
    description = "Creates trap records (-Pcount=5, -Pai=1: how many carry a lure for AI agents) and adds them to keys/traps.json"
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass = "demo.secure.detect.TrapTool"
    jvmArgs("-Dstdout.encoding=UTF-8")
    argumentProviders.add(CommandLineArgumentProvider { listOf(trapCount.getOrElse("5"), "keys/traps.json", trapsWithLure.getOrElse("0")) })
}
