FROM eclipse-temurin:25-jre-alpine
WORKDIR /app
COPY bff/target/bff-*.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-XX:+UseZGC", "-jar", "/app/app.jar"]
