package com.LegitBank.InsiderThreatAnalyzer.service;

import java.util.Comparator;
import java.util.stream.Collectors;
import com.LegitBank.InsiderThreatAnalyzer.model.WeeklyAnomalyPoint;
import com.LegitBank.InsiderThreatAnalyzer.model.IncidentThreatReport;
import com.LegitBank.InsiderThreatAnalyzer.model.WeeklyIncidentBucket;
import com.LegitBank.InsiderThreatAnalyzer.repository.IncidentThreatReportRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import com.LegitBank.InsiderThreatAnalyzer.model.WeeklyAnomalyPoint;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

@Slf4j
@Service
public class IncidentReportingService {

    private final IncidentLogIngestionService ingestionService;
    private final IncidentAnomalyDetectionService anomalyDetectionService;
    private final IncidentThreatReportRepository repository;

    public IncidentReportingService(
            IncidentLogIngestionService ingestionService,
            IncidentAnomalyDetectionService anomalyDetectionService,
            IncidentThreatReportRepository repository) {

        this.ingestionService = ingestionService;
        this.anomalyDetectionService = anomalyDetectionService;
        this.repository = repository;
    }

    public List<IncidentThreatReport> runFullAnalysis() throws Exception {

        List<WeeklyIncidentBucket> buckets = ingestionService.loadWeeklyBuckets();

        if (buckets == null || buckets.isEmpty()) {
            log.warn("No weekly incident buckets found for analysis.");
            return Collections.emptyList();
        }

        List<IncidentThreatReport> reports = new ArrayList<>();

        for (WeeklyIncidentBucket bucket : buckets) {

            IncidentThreatReport report = anomalyDetectionService.analyzeWeek(bucket);

            if (report != null) {
                reports.add(report);
            } else {
                log.warn("Analysis returned null for bucket: {}", bucket);
            }
        }

        if (!reports.isEmpty()) {
            for (IncidentThreatReport report : reports) {
                repository.save(report);
            }
            log.info("Saved {} incident threat reports.", reports.size());
        } else {
            log.warn("No reports were generated.");
        }

        return reports;
    }

    public List<IncidentThreatReport> getAllReports() {
        return repository.findAll();
    }

    @Scheduled(cron = "0 0 3 ? * SUN", zone = "UTC")
    public void scheduledWeeklyAnalysis() {
        try {
            List<IncidentThreatReport> reports = runFullAnalysis();
            log.info("Scheduled analysis completed. {} reports generated.", reports.size());
        } catch (Exception ex) {
            log.error("Scheduled incident analysis failed.", ex);
        }
    }

    public List<WeeklyAnomalyPoint> getAnomalyTrend() {
        return repository.findAll().stream()
                .sorted(Comparator.comparing(IncidentThreatReport::getWeekStart))
                .map(r -> new WeeklyAnomalyPoint(
                r.getWeekStart(),
                r.getTotalIncidents(),
                r.getCriticalIncidents(),
                r.getMisalignedActions(),
                r.getAnomalyScore(),
                r.isIncidentVolumeSpike() || r.isCriticalSpike() || r.isMisalignedSpike()
        ))
                .collect(Collectors.toList());
    }
}
