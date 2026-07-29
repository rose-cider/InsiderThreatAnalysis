package com.LegitBank.InsiderThreatAnalyzer.service;

import com.LegitBank.InsiderThreatAnalyzer.config.AnomalyThresholds;
import com.LegitBank.InsiderThreatAnalyzer.model.*;
import com.LegitBank.InsiderThreatAnalyzer.repository.IncidentThreatReportRepository;
import com.LegitBank.InsiderThreatAnalyzer.util.StatsUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class IncidentAnomalyDetectionService {

    private static final Logger log = LoggerFactory.getLogger(IncidentAnomalyDetectionService.class);

    private final IncidentThreatReportRepository repository;
    private final AnomalyThresholds thresholds;

    public IncidentAnomalyDetectionService(IncidentThreatReportRepository repository,
                                            AnomalyThresholds thresholds) {
        this.repository = repository;
        this.thresholds = thresholds;
    }

    public IncidentThreatReport analyzeWeek(WeeklyIncidentBucket bucket) {
        if (bucket == null) {
            throw new IllegalArgumentException("WeeklyIncidentBucket must not be null");
        }
        List<TrellixIncidentLog> incidents = Optional.ofNullable(bucket.getIncidents())
                .orElseGet(Collections::emptyList);

        long total = incidents.size();
        long critical = countBySeverity(incidents, "critical");
        long major = countBySeverity(incidents, "major");
        long minor = countBySeverity(incidents, "minor");

        long misaligned = incidents.stream()
                .filter(i -> i.getExpectedAction() != null
                        && i.getActualAction() != null
                        && !i.getExpectedAction().equalsIgnoreCase(i.getActualAction()))
                .count();

        long blocked = countByAction(incidents, "BLOCK");
        long allowed = countByAction(incidents, "ALLOW");
        long none = countByAction(incidents, "NONE");

        Map<String, Long> byType = incidents.stream()
                .collect(Collectors.groupingBy(
                        i -> Optional.ofNullable(i.getIncidentType()).orElse("UNKNOWN"),
                        Collectors.counting()
                ));

        // Bounded rolling window instead of the whole table — cheaper, and recent
        // behavior is what should define "normal" for a fast-moving threat surface.
       List<IncidentThreatReport> history = repository.findAll().stream()
        .sorted(Comparator.comparing(IncidentThreatReport::getWeekStart).reversed())
        .limit(thresholds.getTrendWindowWeeks())
        .collect(Collectors.toList());

        AnomalyResult totalAnomaly = evaluate(history, IncidentThreatReport::getTotalIncidents, total);
        AnomalyResult criticalAnomaly = evaluate(history, IncidentThreatReport::getCriticalIncidents, critical);
        AnomalyResult misalignedAnomaly = evaluate(history, IncidentThreatReport::getMisalignedActions, misaligned);

        // Composite score: worst-case z-score across tracked dimensions, floored at 0.
        double anomalyScore = Math.max(0, Math.max(totalAnomaly.zScore,
                Math.max(criticalAnomaly.zScore, misalignedAnomaly.zScore)));

        String summary = buildSummary(bucket, totalAnomaly, criticalAnomaly, misalignedAnomaly, history.size());

        IncidentThreatReport report = new IncidentThreatReport();
        report.setWeekStart(bucket.getWeekStart());
        report.setWeekEnd(bucket.getWeekEnd());
        report.setTotalIncidents(total);
        report.setCriticalIncidents(critical);
        report.setMajorIncidents(major);
        report.setMinorIncidents(minor);
        report.setMisalignedActions(misaligned);
        report.setBlockedIncidents(blocked);
        report.setAllowedIncidents(allowed);
        report.setNoneIncidents(none);
        report.setIncidentsByType(byType);
        report.setIncidentVolumeSpike(totalAnomaly.isAnomaly);
        report.setCriticalSpike(criticalAnomaly.isAnomaly);
        report.setMisalignedSpike(misalignedAnomaly.isAnomaly);
        report.setAnomalyScore(anomalyScore); // add this field to the model
        report.setRiskSummary(summary);

        if (totalAnomaly.isAnomaly || criticalAnomaly.isAnomaly || misalignedAnomaly.isAnomaly) {
            log.warn("Anomaly detected for week {}–{}: {}", bucket.getWeekStart(), bucket.getWeekEnd(), summary);
        }

        return report;
    }

    private AnomalyResult evaluate(List<IncidentThreatReport> history,
                                    java.util.function.ToLongFunction<IncidentThreatReport> extractor,
                                    long currentValue) {
        if (history.size() < thresholds.getMinHistoryWeeks()) {
            // Not enough data to trust a z-score, don't cry wolf on week 2
            return new AnomalyResult(false, 0.0);
        }
        List<Long> values = history.stream().map(extractor::applyAsLong).collect(Collectors.toList());
        double mean = StatsUtil.mean(values);
        double stdDev = StatsUtil.stdDev(values, mean);
        double z = StatsUtil.zScore(currentValue, mean, stdDev);
        boolean isAnomaly = z >= thresholds.getZScoreThreshold();
        return new AnomalyResult(isAnomaly, z);
    }

    private String buildSummary(WeeklyIncidentBucket bucket, AnomalyResult total,
                                 AnomalyResult critical, AnomalyResult misaligned, int historySize) {
        StringBuilder sb = new StringBuilder();
        sb.append("LegitBank weekly insider threat summary (")
                .append(bucket.getWeekStart()).append(" to ").append(bucket.getWeekEnd()).append("). ");

        if (historySize < thresholds.getMinHistoryWeeks()) {
            sb.append("Insufficient history (").append(historySize)
                    .append(" weeks) for statistical anomaly detection; results are informational only. ");
        }
        if (total.isAnomaly) sb.append(String.format("Incident volume spike (z=%.2f). ", total.zScore));
        if (critical.isAnomaly) sb.append(String.format("Critical incidents spiked (z=%.2f). ", critical.zScore));
        if (misaligned.isAnomaly) sb.append(String.format(
                "Actual actions frequently diverge from expected (z=%.2f) — possible policy bypass or misconfiguration. ",
                misaligned.zScore));
        if (!total.isAnomaly && !critical.isAnomaly && !misaligned.isAnomaly) {
            sb.append("No statistically significant anomalies detected.");
        }
        return sb.toString();
    }

    private long countBySeverity(List<TrellixIncidentLog> incidents, String severity) {
        return incidents.stream().filter(i -> severity.equalsIgnoreCase(i.getSeverity())).count();
    }

    private long countByAction(List<TrellixIncidentLog> incidents, String action) {
        return incidents.stream().filter(i -> action.equalsIgnoreCase(i.getActualAction())).count();
    }

    private static class AnomalyResult {
        final boolean isAnomaly;
        final double zScore;
        AnomalyResult(boolean isAnomaly, double zScore) {
            this.isAnomaly = isAnomaly;
            this.zScore = zScore;
        }
    }
}