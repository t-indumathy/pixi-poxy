package com.loginapp.extauthz.config;

import com.loginapp.extauthz.grpc.ExtAuthzGrpcService;
import io.grpc.Server;
import io.grpc.ServerBuilder;
import io.grpc.health.v1.HealthCheckResponse;
import io.grpc.protobuf.services.HealthStatusManager;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;

import java.io.IOException;

@Configuration
public class GrpcServerConfig {

    private static final Logger log = LoggerFactory.getLogger(GrpcServerConfig.class);

    private final ExtAuthzGrpcService extAuthzGrpcService;
    private final int grpcPort;
    private Server grpcServer;

    public GrpcServerConfig(
            ExtAuthzGrpcService extAuthzGrpcService,
            @Value("${extauthz.grpc-port:9090}") int grpcPort) {
        this.extAuthzGrpcService = extAuthzGrpcService;
        this.grpcPort = grpcPort;
    }

    @PostConstruct
    public void startGrpcServer() throws IOException {
        HealthStatusManager health = new HealthStatusManager();
        health.setStatus("", HealthCheckResponse.ServingStatus.SERVING);
        health.setStatus("envoy.service.auth.v3.Authorization", HealthCheckResponse.ServingStatus.SERVING);

        grpcServer = ServerBuilder.forPort(grpcPort)
                .addService(extAuthzGrpcService)
                .addService(health.getHealthService())
                .build()
                .start();
        log.info("Started dedicated Envoy ext_authz gRPC server on port {}", grpcPort);
    }

    @PreDestroy
    public void stopGrpcServer() {
        if (grpcServer != null) {
            grpcServer.shutdown();
        }
    }
}
