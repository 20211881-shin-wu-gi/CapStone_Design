namespace MSIRiskAnalyzer;

// 개별 Sysmon 이벤트의 구조화된 정보
public sealed class SysmonEventInfo
{
    public int EventId { get; set; }

    public long? RecordId { get; set; }

    public string ProviderName { get; set; } = "";

    public string Channel { get; set; } = "";

    public string Computer { get; set; } = "";

    public DateTimeOffset? TimestampUtc { get; set; }

    public DateTimeOffset? EventDataUtcTime { get; set; }

    public string ProcessGuid { get; set; } = "";

    public int? ProcessId { get; set; }

    public string Image { get; set; } = "";

    public string CommandLine { get; set; } = "";

    public string User { get; set; } = "";

    public string IntegrityLevel { get; set; } = "";

    public string ParentProcessGuid { get; set; } = "";

    public int? ParentProcessId { get; set; }

    public string ParentImage { get; set; } = "";

    public string ParentCommandLine { get; set; } = "";

    public string ParentUser { get; set; } = "";

    public string TargetFilename { get; set; } = "";

    public string TargetObject { get; set; } = "";

    public string ImageLoaded { get; set; } = "";

    public string Hashes { get; set; } = "";

    public string RuleName { get; set; } = "";

    // 이벤트 유형별 추가 필드를 보존
    public Dictionary<string, string> EventData { get; } =
        new(StringComparer.OrdinalIgnoreCase);

    public List<string> Warnings { get; } = new();

    // 수집된 이벤트 자체는 권한상승 검증 결과가 아님
    public bool UnauthorizedPrivilegeEscalationVerified =>
        false;
}
