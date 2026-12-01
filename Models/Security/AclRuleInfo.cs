using System.Security.AccessControl;

namespace MSIRiskAnalyzer;

// 개별 ACL 규칙의 원본 정보와 적용 범위를 저장
public sealed class AclRuleInfo
{
    public string Sid { get; set; } = "";

    public AccessControlType AccessType { get; set; }

    public FileSystemRights OriginalRights { get; set; }

    public FileSystemRights MappedRights { get; set; }

    public uint OriginalMask { get; set; }

    public uint MappedMask { get; set; }

    public bool ContainsGenericRights { get; set; }

    public bool IsInherited { get; set; }

    public InheritanceFlags InheritanceFlags { get; set; }

    public PropagationFlags PropagationFlags { get; set; }

    public bool AppliesToCurrentObject { get; set; }

    public bool IsBroadUserGroup { get; set; }
}
