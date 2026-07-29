package com.LegitBank.InsiderThreatAnalyzer.model;

import java.time.LocalDate;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
public class WeeklyAnomalyPoint {
    private LocalDate weekStart;
    private long totalIncidents;
    private long criticalIncidents;
    private long misalignedActions;
    private double anomalyScore;
    private boolean isAnomaly;


    public WeeklyAnomalyPoint(LocalDate weekStart, long totalIncidents, long criticalIncidents,
                               long misalignedActions, double anomalyScore, boolean isAnomaly) {
        this.weekStart = weekStart;
        this.totalIncidents = totalIncidents;
        this.criticalIncidents = criticalIncidents;
        this.misalignedActions = misalignedActions;
        this.anomalyScore = anomalyScore;
        this.isAnomaly = isAnomaly;
    }

}