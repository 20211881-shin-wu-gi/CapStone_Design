namespace MSIRiskAnalyzer;

// 비어 있는 필터는 해당 조건을 적용하지 않음
public sealed class SysmonEventFilterOptions
{
    public List<int> EventIds { get; } = new();

    public List<string> ProcessNames { get; } = new();

    public string UserContains { get; set; } = "";

    public string PathContains { get; set; } = "";

    public bool SystemOnly { get; set; }

    public bool MsiRelatedOnly { get; set; }
}
