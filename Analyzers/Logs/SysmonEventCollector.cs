using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security;

namespace MSIRiskAnalyzer;

// Windows 이벤트 로그를 읽기 전용으로 수집
public static class SysmonEventCollector
{
    private const string LogName =
        "Microsoft-Windows-Sysmon/Operational";

    public static SysmonCollectionResult Collect(
        SysmonCollectionOptions? options = null)
    {
        options ??= new SysmonCollectionOptions();

        var result = new SysmonCollectionResult
        {
            CollectionStartedUtc = DateTimeOffset.UtcNow,
            StartTimeUtc = options.StartTimeUtc.ToUniversalTime(),
            EndTimeUtc = options.EndTimeUtc.ToUniversalTime(),
            MaxEvents = options.MaxEvents
        };

        result.Limitations.Add(
            "수집 결과는 현재 보존된 Sysmon 로그에 한정됩니다.");

        result.Limitations.Add(
            "Sysmon 설정에 따라 일부 이벤트 유형이 기록되지 않을 수 있습니다.");

        result.Limitations.Add(
            "이벤트가 없다는 사실은 해당 행위가 없었다는 증거가 아닙니다.");

        result.Limitations.Add(
            "수집된 이벤트만으로 비인가 권한상승을 확정하지 않습니다.");

        result.Limitations.Add(
            "명령줄 및 이벤트 데이터에는 민감 정보가 포함될 수 있습니다.");

        try
        {
            // 비정상적인 조회 범위 및 과도한 수집 제한
            if (options.StartTimeUtc > options.EndTimeUtc ||
                options.EndTimeUtc - options.StartTimeUtc >
                    TimeSpan.FromDays(90) ||
                options.MaxEvents < 1 ||
                options.MaxEvents > 100000 ||
                options.EventIds.Count == 0 ||
                options.EventIds.Count > 16 ||
                options.EventIds.Any(id => id < 1 || id > 255))
            {
                result.Status = SysmonCollectionStatus.InvalidOptions;
                result.Reason = "이벤트 수집 설정이 올바르지 않습니다.";
                return result;
            }

            int[] eventIds = options.EventIds
                .Distinct()
                .OrderBy(id => id)
                .ToArray();

            result.RequestedEventIds.AddRange(eventIds);

            string queryText = BuildQuery(
                options.StartTimeUtc,
                options.EndTimeUtc,
                eventIds);

            var query = new EventLogQuery(
                LogName,
                PathType.LogName,
                queryText)
            {
                ReverseDirection = options.NewestFirst
            };

            using var reader = new EventLogReader(query);

            while (result.ReadRecordCount < options.MaxEvents)
            {
                using var record = reader.ReadEvent();

                if (record == null)
                {
                    result.QueryExhausted = true;
                    break;
                }

                result.ReadRecordCount++;

                try
                {
                    var parsed = SysmonEventParser.Parse(
                        record.ToXml());

                    result.Events.Add(parsed);
                }
                catch (Exception ex) when (
                    ex is FormatException ||
                    ex is ArgumentException ||
                    ex is System.Xml.XmlException ||
                    ex is EventLogException)
                {
                    result.ParseFailureCount++;

                    // 원본 명령줄 등 민감 정보의 오류 출력 방지
                    if (result.Errors.Count < 100)
                    {
                        result.Errors.Add(
                            $"레코드 {result.ReadRecordCount}: " +
                            ex.GetType().Name);
                    }
                }
            }

            // 최대 건수에 도달하면 추가 레코드 존재 여부 확인
            if (!result.QueryExhausted &&
                result.ReadRecordCount >= options.MaxEvents)
            {
                using var nextRecord = reader.ReadEvent();

                result.LimitReached = nextRecord != null;
                result.QueryExhausted = nextRecord == null;
            }

            if (result.LimitReached ||
                result.ParseFailureCount > 0)
            {
                result.Status = SysmonCollectionStatus.Partial;
                result.Reason =
                    "수집 제한 또는 일부 이벤트 파싱 실패가 발생했습니다.";
            }
            else if (result.Events.Count == 0)
            {
                result.Status = SysmonCollectionStatus.NoEvents;
                result.Reason =
                    "지정한 조건에 해당하는 이벤트가 없습니다.";
            }
            else
            {
                result.Status = SysmonCollectionStatus.Completed;
                result.Reason =
                    "지정한 범위의 이벤트 수집을 완료했습니다.";
            }
        }
        catch (Exception ex) when (
            ex is UnauthorizedAccessException ||
            ex is SecurityException ||
            ex.HResult == unchecked((int)0x80070005))
        {
            result.Status = SysmonCollectionStatus.AccessRestricted;
            result.Reason = "Sysmon 로그 조회 권한이 부족합니다.";
            result.Errors.Add(ex.GetType().Name);
        }
        catch (EventLogNotFoundException ex)
        {
            result.Status = SysmonCollectionStatus.LogUnavailable;
            result.Reason = "Sysmon 이벤트 로그를 찾을 수 없습니다.";
            result.Errors.Add(ex.GetType().Name);
        }
        catch (Exception ex)
        {
            result.Status = result.Events.Count > 0
                ? SysmonCollectionStatus.Partial
                : SysmonCollectionStatus.Failed;

            result.Reason =
                "Sysmon 이벤트 수집 중 오류가 발생했습니다.";

            result.Errors.Add(ex.GetType().Name);
        }
        finally
        {
            result.CollectionEndedUtc = DateTimeOffset.UtcNow;
        }

        return result;
    }

    private static string BuildQuery(
        DateTimeOffset start,
        DateTimeOffset end,
        IEnumerable<int> eventIds)
    {
        // Windows 이벤트 로그의 시간 조건은 UTC 기준
        string startUtc = start.UtcDateTime.ToString(
            "yyyy-MM-ddTHH:mm:ss.fffffffZ",
            CultureInfo.InvariantCulture);

        string endUtc = end.UtcDateTime.ToString(
            "yyyy-MM-ddTHH:mm:ss.fffffffZ",
            CultureInfo.InvariantCulture);

        string eventFilter = string.Join(
            " or ",
            eventIds.Select(id => $"EventID={id}"));

        return
            $"*[System[({eventFilter}) and " +
            $"TimeCreated[@SystemTime >= '{startUtc}' " +
            $"and @SystemTime <= '{endUtc}']]]";
    }
}
