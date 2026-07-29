package com.LegitBank.InsiderThreatAnalyzer.model;

import java.time.LocalDate;
import java.util.List;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
public class WeeklyIncidentBucket {

    private LocalDate weekStart;
    private LocalDate weekEnd;
    private List<TrellixIncidentLog> incidents;

    public WeeklyIncidentBucket(LocalDate weekStart, LocalDate weekEnd, List<TrellixIncidentLog> incidents) {
        this.weekStart = weekStart;
        this.weekEnd = weekEnd;
        this.incidents = incidents;
    }


}