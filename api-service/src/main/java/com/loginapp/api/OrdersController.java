package com.loginapp.api;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Downstream API service trusts x-user-id, x-roles, and x-verified-by injected by
 * Istio ext-authz (Nimbus ML-DSA-65 verifier) for BOTH web and mobile flows.
 */
@RestController
public class OrdersController {

    private final AtomicInteger seq = new AtomicInteger(100);
    private final List<Map<String, Object>> orders = new CopyOnWriteArrayList<>(List.of(
            Map.of("id", "ord-100", "item", "ML-DSA Hardware Token", "quantity", 2, "owner", "user-12345")
    ));

    @GetMapping({"/orders", "/api/mobile/orders"})
    public ResponseEntity<?> listOrders(
            @RequestHeader(value = "x-user-id", required = false) String userId,
            @RequestHeader(value = "x-roles", required = false) String roles,
            @RequestHeader(value = "x-session-id", required = false) String sessionId,
            @RequestHeader(value = "x-auth-alg", required = false) String authAlg,
            @RequestHeader(value = "x-auth-kid", required = false) String authKid,
            @RequestHeader(value = "x-verified-by", required = false) String verifiedBy,
            @RequestHeader(value = "x-verifier-impl", required = false) String verifierImpl,
            @RequestHeader(value = "x-verify-us", required = false) String verifyUs,
            @RequestHeader(value = "authorization", required = false) String rawAuthHeader) {

        if (userId == null || userId.isBlank()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Missing trusted x-user-id header"));
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("userId", userId);
        response.put("roles", roles != null ? roles.split(",") : List.of());
        response.put("sessionId", sessionId != null ? sessionId : "");
        response.put("authAlg", authAlg != null ? authAlg : "");
        response.put("authKid", authKid != null ? authKid : "");
        response.put("verifiedBy", verifiedBy != null ? verifiedBy : "");
        response.put("verifierImpl", verifierImpl != null ? verifierImpl : "");
        response.put("verifyMicros", verifyUs != null ? Long.parseLong(verifyUs) : 0L);
        response.put("authorizationHeaderForwarded", rawAuthHeader != null);
        response.put("orders", new ArrayList<>(orders));
        response.put("timestamp", Instant.now().toString());
        return ResponseEntity.ok(response);
    }

    @PostMapping({"/orders", "/api/mobile/orders"})
    public ResponseEntity<?> createOrder(
            @RequestHeader(value = "x-user-id", required = false) String userId,
            @RequestHeader(value = "x-roles", required = false) String roles,
            @RequestBody Map<String, Object> body) {

        if (userId == null || userId.isBlank()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Missing trusted x-user-id header"));
        }

        String id = "ord-" + seq.incrementAndGet();
        Map<String, Object> order = new LinkedHashMap<>();
        order.put("id", id);
        order.put("item", body.getOrDefault("item", "Default Item"));
        order.put("quantity", body.getOrDefault("quantity", 1));
        order.put("owner", userId);
        order.put("roles", roles != null ? roles : "");
        orders.add(order);

        return ResponseEntity.status(HttpStatus.CREATED).body(order);
    }
}
