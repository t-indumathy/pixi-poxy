FROM eclipse-temurin:25-jre-alpine
WORKDIR /app
COPY ext-authz/target/ext-authz-*.jar app.jar
EXPOSE 8083 9090
ENTRYPOINT ["java", "-XX:+UseZGC", "-jar", "/app/app.jar"]
