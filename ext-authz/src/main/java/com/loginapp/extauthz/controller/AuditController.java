package com.loginapp.extauthz.controller;

import com.loginapp.extauthz.service.AuditService;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class AuditController {

    private final AuditService auditService;

    public AuditController(AuditService auditService) {
        this.auditService = auditService;
    }

    @GetMapping("/ext-authz/audit")
    public Map<String, Object> recentDecisions() {
        return Map.of(
                "pod", System.getenv().getOrDefault("HOSTNAME", "ext-authz"),
                "decisions", auditService.recent()
        );
    }

    @DeleteMapping("/ext-authz/audit")
    public Map<String, Object> clearDecisions() {
        auditService.clear();
        return Map.of("cleared", true);
    }
}
