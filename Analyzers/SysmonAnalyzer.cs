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
                ProcessGuid = GetValue(data, "ProcessGuid")
            });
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
