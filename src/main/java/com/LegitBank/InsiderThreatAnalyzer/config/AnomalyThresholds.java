package com.LegitBank.InsiderThreatAnalyzer.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "anomaly.thresholds")
public class AnomalyThresholds {
    private double zScoreThreshold = 2.5;   // ~99th percentile
    private int minHistoryWeeks = 4;        // don't flag anomalies on thin data
    private int trendWindowWeeks = 12;      // rolling window, not all-time history

    public double getZScoreThreshold() { return zScoreThreshold; }
    public void setZScoreThreshold(double v) { this.zScoreThreshold = v; }
    public int getMinHistoryWeeks() { return minHistoryWeeks; }
    public void setMinHistoryWeeks(int v) { this.minHistoryWeeks = v; }
    public int getTrendWindowWeeks() { return trendWindowWeeks; }
    public void setTrendWindowWeeks(int v) { this.trendWindowWeeks = v; }
}