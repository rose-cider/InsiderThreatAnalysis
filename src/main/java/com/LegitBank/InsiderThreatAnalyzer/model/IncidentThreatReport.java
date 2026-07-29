package com.LegitBank.InsiderThreatAnalyzer.model;

import java.time.LocalDate;
import java.util.Map;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class IncidentThreatReport {

    private LocalDate weekStart;
    private LocalDate weekEnd;

    private long totalIncidents;
    private long criticalIncidents;
    private long majorIncidents;
    private long minorIncidents;

    private long misalignedActions; // actual != expected
    private long blockedIncidents;
    private long allowedIncidents;
    private long noneIncidents;

    // counts by incident type: printer/web/email
    private Map<String, Long> incidentsByType;

    // anomalies
    private boolean incidentVolumeSpike;
    private boolean criticalSpike;
    private boolean misalignedSpike;

    private String riskSummary;

    private double anomalyScore;

    public double getAnomalyScore() {
        return anomalyScore;
    }

    public void setAnomalyScore(double anomalyScore) {
        this.anomalyScore = anomalyScore;
    }

}
