package com.LegitBank.InsiderThreatAnalyzer.model;

import java.time.ZonedDateTime;
import java.time.LocalDate;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

@Getter
@Setter
public class TrellixIncidentLog {

    private String severity;             // minor, major, critical
    private String incidentId;           // 7-digit
    private ZonedDateTime occurredUtc;
    private String classification;       // e.g. "[LegitBank] Singapore ID with 2 threshold"
    private String eventUser;            // e.g. q451
    private String incidentType;         // printer/web/email
    private String actualAction;         // NONE, ALLOW, BLOCK
    private String expectedAction;
    private String connectivityState;    // Online, IP-address

    private Integer evidenceCount;
    private String productVersion;       // e.g. program files msedge.exe
    private String rules;
    private String justificationSelectedAction;
    private String justificationText;

    private String applicationName;
    private String applicationProductName;
    private String connectionDirection;
    private String destination;
    private String destinationApplicationName;
    private String destinationApplicationProductName;
    private String destinationIp;
    private String destinationPath;
    private String destinationPort;
    private String destinationTemplates;

    private String detectedBy;
    private String device;
    private String deviceClass;
    private String deviceDescription;
    private String deviceName;
    private String discoverScanName;
    private String eventId;
    private String evidenceName;
    private String evidencePath;
    private String ip;
    private String ipVersion;
    private String networkSharePath;
    private String printerName;
    private String repositoryName;
    private String resolution;
    private String reviewer;
    private String ruleSet;
    private String sourceIp;
    private String sourcePort;
    private String sourcePath;
    private String status;
    private String systemTreePath;
    private String subject;
    private String vlanId;
    private String volumeLabel;
    private String webRequestUri;

    private String rawLine;              // keep original for debugging

}