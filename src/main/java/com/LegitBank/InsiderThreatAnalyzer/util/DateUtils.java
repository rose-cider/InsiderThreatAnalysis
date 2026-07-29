package com.LegitBank.InsiderThreatAnalyzer.util;

import java.time.*;
import java.time.temporal.TemporalAdjusters;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
public class DateUtils {

    public static LocalDate getWeekStart(ZonedDateTime dt) {
        LocalDate date = dt.toLocalDate();
        return date.with(TemporalAdjusters.previousOrSame(DayOfWeek.MONDAY));
    }

    public static LocalDate getWeekEnd(LocalDate weekStart) {
        return weekStart.plusDays(6);
    }
}