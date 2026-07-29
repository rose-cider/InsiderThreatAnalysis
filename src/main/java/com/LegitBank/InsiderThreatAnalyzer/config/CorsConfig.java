package com.LegitBank.InsiderThreatAnalyzer.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
@Configuration
public class CorsConfig {

    @Bean
    public WebMvcConfigurer corsConfigurer() {

        return new WebMvcConfigurer() {

            @Override
            public void addCorsMappings(CorsRegistry registry) {

                registry.addMapping("/api/**")
                        .allowedOrigins(
                            "http://localhost:8080",
                            "http://127.0.0.1:8080"
                        )
                        .allowedMethods("*")
                        .allowedHeaders("*");

            }

        };

    }

}