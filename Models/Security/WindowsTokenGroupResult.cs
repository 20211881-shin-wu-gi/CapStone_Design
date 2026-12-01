using System;
using System.Collections.Generic;

namespace MSIRiskAnalyzer;

// 사용자 그룹 분석 상태
public enum WindowsTokenGroupAnalysisStatus
{
    NotAnalyzed,
    Completed,
    Partial,
    Failed
}

// Windows 토큰 그룹 속성
[Flags]
public enum WindowsTokenGroupAttributes : uint
{
    None = 0,
    Mandatory = 0x00000001,
    EnabledByDefault = 0x00000002,
    Enabled = 0x00000004,
    Owner = 0x00000008,
    DenyOnly = 0x00000010,
    Integrity = 0x00000020,
    IntegrityEnabled = 0x00000040,
    Resource = 0x20000000,
    LogonId = 0xC0000000
}

// 토큰 그룹의 출처
public enum WindowsTokenGroupSource
{
    TokenGroups,
    RestrictedSids
}

// 개별 그룹 SID 및 속성 분석 결과
public sealed class WindowsTokenGroupInfo
{
    public string Sid { get; set; } = "";

    public AclPrincipalKind PrincipalKind { get; set; }

    public WindowsTokenGroupSource Source { get; set; }

    public uint OriginalAttributes { get; set; }

    public WindowsTokenGroupAttributes Attributes { get; set; }

    public uint UnknownAttributeBits { get; set; }

    public bool IsBroadUserGroup { get; set; }

    public bool IsMandatory { get; set; }

    public bool IsEnabledByDefault { get; set; }

    public bool IsEnabled { get; set; }

    public bool IsOwner { get; set; }

    public bool IsDenyOnly { get; set; }

    public bool IsIntegrity { get; set; }

    public bool IsIntegrityEnabled { get; set; }

    public bool IsLogonId { get; set; }

    public bool IsResource { get; set; }

    public bool HasConflictingAttributes { get; set; }

    public bool SidVerified { get; set; }

    public bool EffectiveAccessVerified { get; set; }
}

// 현재 보안 토큰의 그룹 분석 결과
public sealed class WindowsTokenGroupResult
{
    public WindowsTokenGroupAnalysisStatus Status { get; set; }
        = WindowsTokenGroupAnalysisStatus.NotAnalyzed;

    public string Reason { get; set; } = "";

    public string CurrentUser { get; set; } = "";

    public string UserSid { get; set; } = "";

    public bool IdentityVerified { get; set; }

    public bool TokenGroupsVerified { get; set; }

    public bool RestrictedSidsVerified { get; set; }

    public bool TokenGroupMembershipVerified { get; set; }

    public bool HasRestrictedSids => RestrictedSids.Count > 0;

    public int TotalGroupCount => Groups.Count;

    public int RestrictedSidCount => RestrictedSids.Count;

    public int EnabledGroupCount { get; set; }

    public int DenyOnlyGroupCount { get; set; }

    public int DisabledGroupCount { get; set; }

    public int BroadUserGroupCount { get; set; }

    public int UnknownAttributeGroupCount { get; set; }

    public int ConflictingAttributeGroupCount { get; set; }

    public bool EffectiveAccessVerified { get; set; }

    public bool StandardUserAccountVerified { get; set; }

    public bool TokenModified { get; set; }

    public List<WindowsTokenGroupInfo> Groups { get; } = new();

    public List<WindowsTokenGroupInfo> RestrictedSids { get; }
        = new();

    public List<string> Errors { get; } = new();

    public List<string> Limitations { get; } = new();
}
