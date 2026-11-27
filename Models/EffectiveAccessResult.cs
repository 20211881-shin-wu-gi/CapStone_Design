namespace MSIRiskAnalyzer;

// 개별 파일 접근 검사 결과
public enum FileAccessStatus
{
    NotTested,
    Allowed,
    Denied,
    Unknown
}

// 전체 접근 검사 진행 상태
public enum EffectiveAccessStatus
{
    NotTested,
    Completed,
    StandardUserRequired,
    Failed
}

// 유효 권한 분석 결과를 저장하는 모델
public class EffectiveAccessResult
{
    public string CurrentUser { get; set; } = "";

    public string UserSid { get; set; } = "";

    public bool IsAdministrator { get; set; }

    public bool IsSystem { get; set; }

    public string TargetPath { get; set; } = "";

    public FileAccessStatus ReadAccess { get; set; }
        = FileAccessStatus.NotTested;

    public FileAccessStatus WriteAccess { get; set; }
        = FileAccessStatus.NotTested;

    public EffectiveAccessStatus Status { get; set; }
        = EffectiveAccessStatus.NotTested;

    public string Evidence { get; set; } = "";
}
