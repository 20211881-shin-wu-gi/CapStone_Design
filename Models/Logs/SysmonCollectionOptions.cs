namespace MSIRiskAnalyzer;

// Sysmon 이벤트 수집 범위 및 제한 설정
public sealed class SysmonCollectionOptions
{
    public DateTimeOffset StartTimeUtc { get; set; } =
        DateTimeOffset.UtcNow.AddHours(-24);

    public DateTimeOffset EndTimeUtc { get; set; } =
        DateTimeOffset.UtcNow;

    public List<int> EventIds { get; } =
        new() { 1, 5, 7, 11, 12, 13, 14, 23, 26 };

    public int MaxEvents { get; set; } = 5000;

    public bool NewestFirst { get; set; } = true;
}
