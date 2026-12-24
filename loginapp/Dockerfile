FROM eclipse-temurin:25-jre-alpine
WORKDIR /app
COPY loginapp/target/loginapp-*.jar app.jar
EXPOSE 8081
ENTRYPOINT ["java", "-XX:+UseZGC", "-jar", "/app/app.jar"]
