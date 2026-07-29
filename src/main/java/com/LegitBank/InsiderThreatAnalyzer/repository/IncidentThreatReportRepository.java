package com.LegitBank.InsiderThreatAnalyzer.repository;

import com.LegitBank.InsiderThreatAnalyzer.model.IncidentThreatReport;
import org.springframework.stereotype.Repository;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
@Repository
public class IncidentThreatReportRepository {

    private final List<IncidentThreatReport> reports = new ArrayList<>();

    public void save(IncidentThreatReport report) {
        reports.add(report);
    }

    public List<IncidentThreatReport> findAll() {
        return new ArrayList<>(reports);
    }

    public Optional<IncidentThreatReport> findByWeekStart(LocalDate weekStart) {
        return reports.stream()
                .filter(r -> weekStart.equals(r.getWeekStart()))
                .findFirst();
    }
}