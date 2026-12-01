using System.Globalization;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// 실행 증거의 시간대를 명시적으로 처리
public static class DynamicEvidenceTimeParser
{
    public static bool TryParseUtc(
        string? value,
        TimeZoneInfo? sourceTimeZone,
        out DateTimeOffset utc,
        out string reason)
    {
        utc = default;
        reason = "";

        if (string.IsNullOrWhiteSpace(value))
        {
            reason = "실행 시각이 없습니다.";
            return false;
        }

        string text = value.Trim();

        // 시간대가 명시된 시각은 해당 오프셋을 사용
        bool hasOffset = Regex.IsMatch(
            text,
            @"(?:Z|[+-]\d{2}:\d{2}|[+-]\d{4})$",
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant);

        if (hasOffset)
        {
            if (!DateTimeOffset.TryParse(
                text,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AllowWhiteSpaces,
                out DateTimeOffset parsed))
            {
                reason = "시간대가 포함된 시각을 해석할 수 없습니다.";
                return false;
            }

            utc = parsed.ToUniversalTime();
            reason = "명시된 시간대를 기준으로 UTC 변환";
            return true;
        }

        // 시간대가 없는 기록은 임의로 UTC로 간주하지 않음
        if (sourceTimeZone is null)
        {
            reason = "원본 실행 시각의 시간대가 확인되지 않았습니다.";
            return false;
        }

        string[] formats =
        {
            "yyyy-MM-dd HH:mm:ss",
            "yyyy-MM-dd HH:mm:ss.FFFFFFF",
            "yyyy-MM-ddTHH:mm:ss",
            "yyyy-MM-ddTHH:mm:ss.FFFFFFF"
        };

        if (!DateTime.TryParseExact(
            text,
            formats,
            CultureInfo.InvariantCulture,
            DateTimeStyles.None,
            out DateTime localTime))
        {
            reason = "지원하지 않는 실행 시각 형식입니다.";
            return false;
        }

        localTime = DateTime.SpecifyKind(
            localTime,
            DateTimeKind.Unspecified);

        // 일광 절약 시간으로 인한 모호한 시각 제외
        if (sourceTimeZone.IsInvalidTime(localTime) ||
            sourceTimeZone.IsAmbiguousTime(localTime))
        {
            reason = "원본 시간대에서 모호하거나 유효하지 않은 시각입니다.";
            return false;
        }

        try
        {
            DateTime converted = TimeZoneInfo.ConvertTimeToUtc(
                localTime,
                sourceTimeZone);

            utc = new DateTimeOffset(
                converted,
                TimeSpan.Zero);

            reason =
                $"지정된 원본 시간대({sourceTimeZone.Id}) 기준 UTC 변환";

            return true;
        }
        catch (ArgumentException)
        {
            reason = "UTC 시각 변환에 실패했습니다.";
            return false;
        }
    }
}
