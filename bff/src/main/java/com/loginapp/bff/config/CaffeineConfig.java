package com.loginapp.bff.config;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.loginapp.bff.model.Session;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.time.Duration;

/**
 * LLD Section 7.2: Caffeine local cache: 10k entries, 5 min TTL, recordStats(), target hit > 95%.
 */
@Configuration
public class CaffeineConfig {

    @Bean
    public Cache<String, Session> sessionLocalCache() {
        return Caffeine.newBuilder()
                .maximumSize(10_000)
                .expireAfterWrite(Duration.ofMinutes(5))
                .recordStats()
                .build();
    }
}
