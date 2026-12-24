package com.loginapp.bff.config;

import com.github.benmanes.caffeine.cache.Cache;
import com.loginapp.bff.model.Session;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.Message;
import org.springframework.data.redis.connection.MessageListener;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.listener.PatternTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;

import java.nio.charset.StandardCharsets;

/**
 * LLD Flow 5: Subscribes to Redis pub/sub "session:invalidate:*" so logout immediately
 * evicts the session from local Caffeine cache across all BFF replicas.
 */
@Configuration
public class RedisConfig {

    private static final Logger log = LoggerFactory.getLogger(RedisConfig.class);

    @Bean
    public RedisMessageListenerContainer redisMessageListenerContainer(
            RedisConnectionFactory connectionFactory,
            Cache<String, Session> sessionLocalCache) {
        RedisMessageListenerContainer container = new RedisMessageListenerContainer();
        container.setConnectionFactory(connectionFactory);
        MessageListener listener = (Message message, byte[] pattern) -> {
            String sessionId = new String(message.getBody(), StandardCharsets.UTF_8);
            sessionLocalCache.invalidate(sessionId);
            log.info("Evicted sid={} from local Caffeine cache via Redis pub/sub", sessionId);
        };
        container.addMessageListener(listener, new PatternTopic("session:invalidate:*"));
        return container;
    }
}
