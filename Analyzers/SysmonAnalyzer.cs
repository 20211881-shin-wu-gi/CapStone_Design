using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;

namespace MSIRiskAnalyzer;

public sealed class SysmonProcessEvent
{
    public DateTime Timestamp { get; set; }
    public string Image { get; set; } = "";
    public string CommandLine { get; set; } = "";
    public string User { get; set; } = "";
    public string ParentImage { get; set; } = "";
    public string ProcessGuid { get; set; } = "";
    public string ParentProcessGuid { get; set; } = "";
}

public static class SysmonAnalyzer
{
    public static List<SysmonProcessEvent> GetRecentEvents(int maxEvents = 100)
    {
        var results = new List<SysmonProcessEvent>();

        string logName = "Microsoft-Windows-Sysmon/Operational";

        var query = new EventLogQuery(
            logName,
            PathType.LogName,
            "*[System[(EventID=1)]]")
        {
            ReverseDirection = true
        };

        using var reader = new EventLogReader(query);

        for (int i = 0; i < maxEvents; i++)
        {
            using var record = reader.ReadEvent();

            if (record == null)
                break;

            var xml = XDocument.Parse(record.ToXml());

            XNamespace ns =
                "http://schemas.microsoft.com/win/2004/08/events/event";

            var data = new Dictionary<string, string>(
                StringComparer.OrdinalIgnoreCase);

            foreach (var item in xml.Descendants(ns + "Data"))
            {
                string? name = item.Attribute("Name")?.Value;

                if (name != null)
                    data[name] = item.Value;
            }

            string image = GetValue(data, "Image");

            if (!image.EndsWith("\\msiexec.exe",
                    StringComparison.OrdinalIgnoreCase) &&
                !image.EndsWith("\\powershell.exe",
                    StringComparison.OrdinalIgnoreCase))
                continue;

            results.Add(new SysmonProcessEvent
            {
                Timestamp = record.TimeCreated ?? DateTime.MinValue,
                Image = image,
                CommandLine = GetValue(data, "CommandLine"),
                User = GetValue(data, "User"),
                ParentImage = GetValue(data, "ParentImage"),
                ProcessGuid = GetValue(data, "ProcessGuid"),
                ParentProcessGuid = GetValue(data, "ParentProcessGuid")
            });
        }

        return results;
    }


    // 지정된 시각을 기준으로 Sysmon 프로세스 이벤트 검색
    public static List<SysmonProcessEvent> GetEventsAround(
        DateTime targetTime,
        int minutes = 5)
    {
        var results = new List<SysmonProcessEvent>();

        // 이벤트 로그의 TimeCreated 조건은 UTC 기준으로 검색
        DateTime utcTime = targetTime.ToUniversalTime();

        DateTime start = utcTime.AddMinutes(-minutes);
        DateTime end = utcTime.AddMinutes(minutes);

        string startUtc = start.ToString(
            "yyyy-MM-ddTHH:mm:ss.fffZ",
            System.Globalization.CultureInfo.InvariantCulture);

        string endUtc = end.ToString(
            "yyyy-MM-ddTHH:mm:ss.fffZ",
            System.Globalization.CultureInfo.InvariantCulture);

        string queryText =
            "*[System[(EventID=1) and " +
            $"TimeCreated[@SystemTime >= '{startUtc}' " +
            $"and @SystemTime <= '{endUtc}']]]";

        var query = new EventLogQuery(
            "Microsoft-Windows-Sysmon/Operational",
            PathType.LogName,
            queryText);

        using var reader = new EventLogReader(query);

        EventRecord? record;

        while ((record = reader.ReadEvent()) != null)
        {
            using (record)
            {
                var xml = XDocument.Parse(record.ToXml());

                XNamespace ns =
                    "http://schemas.microsoft.com/win/2004/08/events/event";

                var data = new Dictionary<string, string>(
                    StringComparer.OrdinalIgnoreCase);

                foreach (var item in xml.Descendants(ns + "Data"))
                {
                    string? name = item.Attribute("Name")?.Value;

                    if (name != null)
                        data[name] = item.Value;
                }

                string image = GetValue(data, "Image");

                if (!image.EndsWith(
                        @"\msiexec.exe",
                        StringComparison.OrdinalIgnoreCase) &&
                    !image.EndsWith(
                        @"\powershell.exe",
                        StringComparison.OrdinalIgnoreCase))
                    continue;

                results.Add(new SysmonProcessEvent
                {
                    Timestamp = record.TimeCreated ?? DateTime.MinValue,
                    Image = image,
                    CommandLine = GetValue(data, "CommandLine"),
                    User = GetValue(data, "User"),
                    ParentImage = GetValue(data, "ParentImage"),
                    ProcessGuid = GetValue(data, "ProcessGuid"),

                    // Sysmon에서 부모 프로세스의 GUID 수집
                    ParentProcessGuid = GetValue(data, "ParentProcessGuid")
                });
            }
        }

        return results;
    }


    private static string GetValue(
        Dictionary<string, string> data, string key)
    {
        return data.TryGetValue(key, out string? value)
            ? value
            : "";
    }
}
