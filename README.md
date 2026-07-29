# InsiderThreatAnalyzer

A Spring Boot service that ingests weekly insider threat incident data (currently sourced from Trellix logs) and flags anomalous weeks using statistical analysis. Built for LegitBank's internal security tooling.

## What it does

Every week, incidents get bucketed together and run through the anomaly detection service. The service looks at things like total incident volume, critical incident counts, and how often the "actual" action taken on an incident (block, allow, none) diverges from the "expected" action. It compares this week's numbers against recent history and flags anything that's a statistical outlier, not just a big number.

The output is a weekly report with counts, a risk summary in plain English, and a numeric anomaly score, plus a chart-ready endpoint so you can visualize the trend over time.

## How the anomaly detection works

The core logic lives in `IncidentAnomalyDetectionService`. For a given week, it computes:

- Total incidents, broken down by severity (critical, major, minor)
- How many incidents had a mismatch between expected and actual action
- Counts by action type (BLOCK, ALLOW, NONE)
- Incident counts grouped by type

It then pulls a rolling window of recent historical reports (defaults to the last 12 weeks, configurable) and calculates a z-score for total incidents, critical incidents, and misaligned actions. A week gets flagged as anomalous if any of those z-scores cross a configurable threshold (default 2.5, roughly the 99th percentile).

This is deliberately not a fixed multiplier like "flag anything 1.5x above average." A flat multiplier fires just as easily whether your data is steady or naturally noisy. Z-scores account for how much variance is normal for your specific incident volume, so a week that's high but within normal fluctuation doesn't get flagged, while a genuinely unusual week does.

There's also a minimum history guard. If there aren't at least 4 weeks of prior data (configurable), the service won't try to flag anomalies at all, it'll just report the numbers and note that there isn't enough history yet. This stops the system from crying wolf in its first few weeks of operation when there's nothing to compare against.

### Configuration

These live under `anomaly.thresholds` in `application.properties` or `application.yml`, backed by `AnomalyThresholds`:

```properties
anomaly.thresholds.z-score-threshold=2.5
anomaly.thresholds.min-history-weeks=4
anomaly.thresholds.trend-window-weeks=12
```

Bump `z-score-threshold` up if you're getting too many false positives, or down if genuine anomalies are slipping through. `trend-window-weeks` controls how far back the "normal" baseline looks, a shorter window reacts faster to recent behavior changes, a longer one is more stable but slower to adapt.

## Project structure

```
src/main/java/com/LegitBank/InsiderThreatAnalyzer/
├── controller/
│   └── IncidentAnalysisController.java   # REST endpoints
├── service/
│   ├── IncidentAnomalyDetectionService.java   # core detection logic
│   └── IncidentReportingService.java          # orchestration, chart data
├── model/
│   ├── TrellixIncidentLog.java
│   ├── WeeklyIncidentBucket.java
│   ├── IncidentThreatReport.java
│   └── WeeklyAnomalyPoint.java           # DTO for chart/trend data
├── repository/
│   └── IncidentThreatReportRepository.java
├── config/
│   └── AnomalyThresholds.java
└── util/
    └── StatsUtil.java                    # mean, stddev, z-score helpers
```

## Current state of the repository

Worth being upfront about this: `IncidentThreatReportRepository` is currently an in-memory, list backed class, not a real database repository. It stores reports in an `ArrayList` and everything is lost on restart. This is fine for local development and testing the detection logic, but it is not production ready.

If you're running this for real, you'll want to swap that out for an actual `JpaRepository` backed by Postgres, H2, or whatever your team standardizes on. Note that as of writing there is no JPA starter or datasource configured in this project on purpose, since none of the current code actually needs it. If you add a real database later, you'll need to add `spring-boot-starter-data-jpa` plus a driver back into `pom.xml` and configure a datasource, and annotate `IncidentThreatReport` as a proper `@Entity`.

## API endpoints

All endpoints are under `/api/incidents`.

### `POST /api/incidents/analyze`

Runs a full analysis across all weekly buckets and returns the resulting list of reports. This is what you'd hook up to a scheduled job or trigger manually after new incident data lands.

```bash
curl -X POST http://localhost:8080/api/incidents/analyze
```

### `GET /api/incidents/reports`

Returns every report that's been generated so far, including risk summaries, spike flags, and anomaly scores.

```bash
curl http://localhost:8080/api/incidents/reports
```

### `GET /api/incidents/reports/chart`

Returns a simplified, chart-friendly list of weekly data points (`WeeklyAnomalyPoint`), sorted by week. Each point includes total incidents, critical incidents, misaligned actions, the anomaly score, and a boolean flag for whether that week was anomalous. This is meant to be plugged straight into a frontend charting library like Chart.js.

```bash
curl http://localhost:8080/api/incidents/reports/chart
```

Example response:

```json
[
  {
    "weekStart": "2026-06-01",
    "totalIncidents": 42,
    "criticalIncidents": 3,
    "misalignedActions": 1,
    "anomalyScore": 0.8,
    "isAnomaly": false
  },
  {
    "weekStart": "2026-06-08",
    "totalIncidents": 130,
    "criticalIncidents": 9,
    "misalignedActions": 6,
    "anomalyScore": 3.1,
    "isAnomaly": true
  }
]
```

## Running locally

```bash
mvn spring-boot:run
```

The app starts on port 8080 by default. Since there's no database wired up right now, the app should start cleanly with no extra configuration needed.

## Testing

Unit tests for the anomaly detection logic live alongside the service and cover a few key scenarios worth knowing about:

- A week with too little history behind it should never get flagged, regardless of how high the numbers are.
- A genuine spike against a stable, low variance history should get flagged.
- A high number that's still within a wide, naturally noisy history should NOT get flagged, this is the test that actually proves the z-score approach is doing something the old fixed multiplier approach couldn't.

Run tests with:

```bash
mvn test
```

If you want to poke at things manually instead, spin up the app and use the curl commands above, or build a small HTML page with Chart.js pointed at `/api/incidents/reports/chart` to see the trend visually. Just remember to enable CORS on the controller (`@CrossOrigin`) if you're loading that HTML file from your local filesystem rather than serving it from the same origin.

## Known limitations and next steps

- No persistence. Restarting the app wipes all historical reports, and since the anomaly detection depends on having enough history, this can quietly make everything look like "insufficient data" again after every deploy.
- No authentication or authorization on the endpoints. This is an internal security tool analyzing sensitive insider threat data, so that's a gap worth closing before this goes anywhere near production.
- Error handling on the controller currently swallows exceptions into a generic 500. Worth adding proper logging so failures are actually debuggable.
- No scheduled trigger for `/analyze` yet. Right now it has to be called manually or via an external scheduler.
