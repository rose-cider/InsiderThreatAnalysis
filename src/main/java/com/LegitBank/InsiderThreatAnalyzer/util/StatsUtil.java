package com.LegitBank.InsiderThreatAnalyzer.util;

import java.util.List;

public final class StatsUtil {

    private StatsUtil() {}

    public static double mean(List<Long> values) {
        return values.stream().mapToLong(Long::longValue).average().orElse(0.0);
    }

    public static double stdDev(List<Long> values, double mean) {
        if (values.size() < 2) return 0.0;
        double variance = values.stream()
                .mapToDouble(v -> Math.pow(v - mean, 2))
                .sum() / (values.size() - 1); // sample stddev
        return Math.sqrt(variance);
    }

    /** Returns 0 if stddev is 0 (flat history) to avoid NaN/Infinity anomalies. */
    public static double zScore(double value, double mean, double stdDev) {
        if (stdDev == 0.0) return 0.0;
        return (value - mean) / stdDev;
    }
}