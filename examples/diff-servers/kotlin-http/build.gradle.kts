// Minimal Kotlin SDK server for the cancellation checks; same versions as the SDK's
// samples/simple-streamable-server (Kotlin 2.4.21, Ktor 3.6.1, kotlin-sdk-server 0.16.0).
plugins {
    kotlin("jvm") version "2.4.21"
    application
}

application {
    mainClass.set("MainKt")
}

dependencies {
    implementation(platform("io.ktor:ktor-bom:3.6.1"))
    implementation("io.modelcontextprotocol:kotlin-sdk-server:0.16.0")
    implementation("io.ktor:ktor-server-netty")
    implementation("org.slf4j:slf4j-nop:2.0.17")
}

kotlin {
    jvmToolchain(21)
}
