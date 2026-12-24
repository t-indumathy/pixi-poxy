FROM eclipse-temurin:25-jre-alpine
WORKDIR /app
COPY api-service/target/api-service-*.jar app.jar
EXPOSE 8082
ENTRYPOINT ["java", "-XX:+UseZGC", "-jar", "/app/app.jar"]
