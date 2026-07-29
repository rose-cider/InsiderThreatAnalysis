package com.LegitBank.InsiderThreatAnalyzer.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Configuration;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
@Configuration
public class AppConfig {

    @Value("${logs.directory}")
    private String logsDirectory;

    @Value("${analysis.timezone:UTC}")
    private String timezone;

    public String getLogsDirectory() {
        return logsDirectory;
    }

    public String getTimezone() {
        return timezone;
    }
}