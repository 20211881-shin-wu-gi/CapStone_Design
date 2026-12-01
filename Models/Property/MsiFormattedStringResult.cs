using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// MSI Formatted 문자열의 참조 유형
public enum MsiFormattedReferenceKind
{
    Unknown,
    Property,
    Directory,
    File,
    ShortFile,
    Component,
    EnvironmentVariable,
    CustomActionData,
    EscapedCharacter,
    NullCharacter
}

// 개별 참조 표현식의 분석 결과
public sealed class MsiFormattedReferenceInfo
{
    public string OriginalToken { get; set; } = "";

    public string ReferenceKey { get; set; } = "";

    public MsiFormattedReferenceKind Kind { get; set; }

    public int StartIndex { get; set; }

    public int Length { get; set; }

    public string ResolvedValue { get; set; } = "";

    public string Status { get; set; } = "NOT ANALYZED";

    public string Reason { get; set; } = "";

    public bool IsResolved { get; set; }

    public bool IsSensitive { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;
}

// 전체 Formatted 문자열 분석 결과
public sealed class MsiFormattedStringResult
{
    public string OriginalValue { get; set; } = "";

    public string ResolvedValue { get; set; } = "";

    public string Status { get; set; } = "NOT ANALYZED";

    public string Reason { get; set; } = "";

    public List<MsiFormattedReferenceInfo> References
        { get; set; } = new();

    public int TotalReferences => References.Count;

    public int ResolvedReferences =>
        References.FindAll(reference => reference.IsResolved).Count;

    public int UnresolvedReferences =>
        TotalReferences - ResolvedReferences;

    public bool ContainsSensitiveReference { get; set; }

    public bool RuntimeVerificationRequired { get; set; } = true;

    public bool RuntimeValueVerified { get; set; }

    public string AnalysisLimitation { get; set; } =
        "정적 문자열 해석 결과는 실제 Windows Installer의 " +
        "런타임 문자열 값을 보장하지 않습니다.";
}
