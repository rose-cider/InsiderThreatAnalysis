package com.LegitBank.InsiderThreatAnalyzer.controller;
import com.LegitBank.InsiderThreatAnalyzer.model.WeeklyAnomalyPoint;
import com.LegitBank.InsiderThreatAnalyzer.model.IncidentThreatReport;
import com.LegitBank.InsiderThreatAnalyzer.service.IncidentReportingService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@RestController
@RequestMapping("/api/incidents")
public class IncidentAnalysisController {

    private final IncidentReportingService incidentReportingService;

    public IncidentAnalysisController(IncidentReportingService incidentReportingService) {
        this.incidentReportingService = incidentReportingService;
    }

    @PostMapping("/analyze")
    public ResponseEntity<List<IncidentThreatReport>> analyzeAll() {
        try {
            List<IncidentThreatReport> reports = incidentReportingService.runFullAnalysis();
            return ResponseEntity.ok(reports);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    @GetMapping("/reports")
    public ResponseEntity<List<IncidentThreatReport>> getReports() {
        List<IncidentThreatReport> reports = incidentReportingService.getAllReports();
        return ResponseEntity.ok(reports);
    }
 

    @GetMapping("/reports/chart")
    public ResponseEntity<List<WeeklyAnomalyPoint>> getAnomalyChartData() {
        return ResponseEntity.ok(incidentReportingService.getAnomalyTrend());
    }
}
