package com.LegitBank.InsiderThreatAnalyzer.service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import com.LegitBank.InsiderThreatAnalyzer.config.AppConfig;
import com.LegitBank.InsiderThreatAnalyzer.model.TrellixIncidentLog;
import com.LegitBank.InsiderThreatAnalyzer.model.WeeklyIncidentBucket;
import com.LegitBank.InsiderThreatAnalyzer.util.DateUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Service;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Slf4j
@Service
public class IncidentLogIngestionService {

    private final AppConfig appConfig;

    public IncidentLogIngestionService(AppConfig appConfig) {
        this.appConfig = appConfig;
    }

public List<WeeklyIncidentBucket> loadWeeklyBuckets() throws Exception {

        String dirPath = appConfig.getLogsDirectory();
        ZoneId zoneId = ZoneId.of(appConfig.getTimezone());

        log.info("Loading incident logs from: {}", dirPath);

        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        Resource[] resources;

        try {
            resources = resolver.getResources(dirPath + "/*.{csv,log}");
        } catch (Exception e) {
            log.error("Failed to resolve log resources from {}", dirPath, e);
            return Collections.emptyList();
        }

        if (resources.length == 0) {
            log.warn("No CSV or LOG files found in {}", dirPath);
            return Collections.emptyList();
        }

        log.info("Found {} log files", resources.length);

        List<TrellixIncidentLog> allIncidents = new ArrayList<>();

        for (Resource resource : resources) {

            log.info("Reading file: {}", resource.getFilename());

            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(
                            resource.getInputStream(),
                            StandardCharsets.UTF_8))) {

                CSVParser parser = CSVFormat.DEFAULT
                        .builder()
                        .setHeader()
                        .setSkipHeaderRecord(true)
                        .build()
                        .parse(br);

                for (CSVRecord record : parser) {

                    TrellixIncidentLog incident
                            = parseTrellixIncidentRecord(record, zoneId);

                    if (incident != null) {
                        allIncidents.add(incident);
                    }
                }
            }
        }

        log.info("Total incidents loaded: {}", allIncidents.size());

        if (allIncidents.isEmpty()) {
            return Collections.emptyList();
        }

        Map<LocalDate, List<TrellixIncidentLog>> byWeekStart
                = allIncidents.stream()
                        .collect(Collectors.groupingBy(
                                incident
                                -> DateUtils.getWeekStart(
                                        incident.getOccurredUtc()
                                )
                        ));

        List<WeeklyIncidentBucket> buckets = new ArrayList<>();

        byWeekStart.forEach((weekStart, incidents) -> {

            buckets.add(
                    new WeeklyIncidentBucket(
                            weekStart,
                            DateUtils.getWeekEnd(weekStart),
                            incidents
                    )
            );
        });

        log.info("Generated {} weekly buckets", buckets.size());

        return buckets;
    }

    private TrellixIncidentLog parseTrellixIncidentRecord(
            CSVRecord record,
            ZoneId zoneId) {

        try {
            TrellixIncidentLog incident = new TrellixIncidentLog();

            incident.setSeverity(record.get("Severity"));
            incident.setIncidentId(record.get("Incident ID"));

            LocalDateTime occurred
                    = LocalDateTime.parse(
                            record.get("Occurred (UTC)"),
                            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
                    );

            incident.setOccurredUtc(occurred.atZone(zoneId));

            incident.setClassification(record.get("Classification"));
            incident.setEventUser(record.get("Event user"));
            incident.setIncidentType(record.get("Incident type"));
            incident.setActualAction(record.get("Actual action"));
            incident.setExpectedAction(record.get("Expected action"));
            incident.setConnectivityState(record.get("Connectivity State"));

            String evidenceCount = record.get("Evidence Count");
            if (evidenceCount != null && !evidenceCount.isBlank()) {
                incident.setEvidenceCount(Integer.parseInt(evidenceCount));
            }

            incident.setProductVersion(record.get("Product version"));
            incident.setRules(record.get("Rules"));
            incident.setJustificationSelectedAction(
                    record.get("Justification Selected Action")
            );
            incident.setJustificationText(
                    record.get("Justification Text")
            );

            incident.setApplicationName(
                    record.get("Application Name")
            );
            incident.setApplicationProductName(
                    record.get("Application Product Name")
            );

            incident.setConnectionDirection(
                    record.get("Connection Direction")
            );

            incident.setDestination(
                    record.get("Destination")
            );
            incident.setDestinationApplicationName(
                    record.get("Destination Application Name")
            );
            incident.setDestinationApplicationProductName(
                    record.get("Destination Application Product Name")
            );

            incident.setDestinationIp(
                    record.get("Destination IP")
            );
            incident.setDestinationPath(
                    record.get("Destination path")
            );

            incident.setDestinationPort(
                    record.get("Destination Port")
            );
            incident.setDestinationTemplates(
                    record.get("Destination Templates")
            );

            incident.setDetectedBy(
                    record.get("Detected by")
            );

            incident.setDevice(
                    record.get("Device")
            );

            incident.setDeviceClass(
                    record.get("Device class")
            );

            incident.setDeviceDescription(
                    record.get("Device description")
            );

            incident.setDeviceName(
                    record.get("Device name")
            );

            incident.setDiscoverScanName(
                    record.get("Discover scan name")
            );

            incident.setEventId(
                    record.get("Event ID")
            );

            incident.setEvidenceName(
                    record.get("Evidence name")
            );

            incident.setEvidencePath(
                    record.get("Evidence Path")
            );

            incident.setIp(
                    record.get("IP")
            );

            incident.setIpVersion(
                    record.get("IP Version")
            );

            incident.setNetworkSharePath(
                    record.get("Network share path")
            );

            incident.setPrinterName(
                    record.get("Printer name")
            );

            incident.setRepositoryName(
                    record.get("Repository name")
            );

            incident.setResolution(
                    record.get("Resolution")
            );

            incident.setReviewer(
                    record.get("Reviewer")
            );

            incident.setRuleSet(
                    record.get("Rule set")
            );

            incident.setSourceIp(
                    record.get("Source IP")
            );
            incident.setSourcePort(
                    record.get("Source Port")
            );

            incident.setSourcePath(
                    record.get("Source Path")
            );

            incident.setStatus(
                    record.get("Status")
            );

            incident.setSystemTreePath(
                    record.get("System Tree path")
            );

            incident.setSubject(
                    record.get("Subject")
            );

            incident.setVlanId(
                    record.get("VLAN ID")
            );

            incident.setVolumeLabel(
                    record.get("Volume label")
            );

            incident.setWebRequestUri(
                    record.get("Web request URI")
            );

            incident.setRawLine(record.toString());

            return incident;

        } catch (Exception e) {
            log.error(
                    "Failed parsing incident record: {}",
                    record,
                    e
            );
            return null;
        }
    }
}
