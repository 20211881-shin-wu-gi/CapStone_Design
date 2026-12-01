using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace MSIRiskAnalyzer;

// Sysmon XML 이벤트를 공통 데이터 모델로 변환
public static class SysmonEventParser
{
    private static readonly XNamespace Ns =
        "http://schemas.microsoft.com/win/2004/08/events/event";

    public static SysmonEventInfo Parse(string xml)
    {
        if (string.IsNullOrWhiteSpace(xml))
            throw new ArgumentException("이벤트 XML이 비어 있습니다.");

        // 외부 엔터티 및 과도한 XML 입력 방지
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 4_000_000
        };

        using var input = new StringReader(xml);
        using var reader = XmlReader.Create(input, settings);

        var document = XDocument.Load(reader);

        var root = document.Root;

        if (root == null || root.Name != Ns + "Event")
            throw new FormatException("이벤트 XML 형식이 올바르지 않습니다.");

        var system = root.Element(Ns + "System")
            ?? throw new FormatException("System 정보가 없습니다.");

        string provider =
            system.Element(Ns + "Provider")
                ?.Attribute("Name")?.Value ?? "";

        if (!provider.Equals(
                "Microsoft-Windows-Sysmon",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException("Sysmon 이벤트가 아닙니다.");
        }

        if (!int.TryParse(
                system.Element(Ns + "EventID")?.Value,
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out int eventId) || eventId <= 0)
        {
            throw new FormatException("Event ID가 올바르지 않습니다.");
        }

        var result = new SysmonEventInfo
        {
            EventId = eventId,
            ProviderName = provider,
            RecordId = ParseLong(
                system.Element(Ns + "EventRecordID")?.Value),
            Channel =
                system.Element(Ns + "Channel")?.Value ?? "",
            Computer =
                system.Element(Ns + "Computer")?.Value ?? "",
            TimestampUtc = ParseUtc(
                system.Element(Ns + "TimeCreated")
                    ?.Attribute("SystemTime")?.Value)
        };

        if (result.TimestampUtc == null)
            result.Warnings.Add("이벤트 기록 시각을 해석할 수 없습니다.");

        if (result.RecordId == null)
            result.Warnings.Add("이벤트 레코드 ID가 없습니다.");

        var eventData = root.Element(Ns + "EventData");

        if (eventData == null)
        {
            result.Warnings.Add("EventData 정보가 없습니다.");
        }
        else
        {
            foreach (var item in eventData.Elements(Ns + "Data"))
            {
                string? name = item.Attribute("Name")?.Value;

                if (string.IsNullOrWhiteSpace(name))
                    continue;

                // 중복 필드는 최초 값을 유지하고 경고 기록
                if (!result.EventData.TryAdd(name, item.Value))
                    result.Warnings.Add("중복 EventData 필드: " + name);
            }
        }

        string Get(string key) =>
            result.EventData.TryGetValue(key, out string? value)
                ? value : "";

        result.EventDataUtcTime = ParseUtc(Get("UtcTime"));

        result.ProcessGuid = Get("ProcessGuid");
        result.ProcessId = ParseInt(Get("ProcessId"));
        result.Image = Get("Image");
        result.CommandLine = Get("CommandLine");
        result.User = Get("User");
        result.IntegrityLevel = Get("IntegrityLevel");

        result.ParentProcessGuid = Get("ParentProcessGuid");
        result.ParentProcessId = ParseInt(Get("ParentProcessId"));
        result.ParentImage = Get("ParentImage");
        result.ParentCommandLine = Get("ParentCommandLine");
        result.ParentUser = Get("ParentUser");

        result.TargetFilename = Get("TargetFilename");
        result.TargetObject = Get("TargetObject");
        result.ImageLoaded = Get("ImageLoaded");
        result.Hashes = Get("Hashes");
        result.RuleName = Get("RuleName");

        return result;
    }

    private static DateTimeOffset? ParseUtc(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        return DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal |
            DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset parsed)
                ? parsed.ToUniversalTime()
                : null;
    }

    private static int? ParseInt(string? value)
    {
        return int.TryParse(
            value,
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out int parsed) && parsed >= 0
                ? parsed : null;
    }

    private static long? ParseLong(string? value)
    {
        return long.TryParse(
            value,
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out long parsed) && parsed >= 0
                ? parsed : null;
    }
}
