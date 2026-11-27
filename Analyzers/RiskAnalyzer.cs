using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

public static class RiskAnalyzer
{
    private static readonly string[] BroadGroupSids =
    {
        "S-1-1-0",
        "S-1-5-11",
        "S-1-5-32-545"
    };

    private enum AclCheck
    {
        Unknown,
        NotWritable,
        Writable
    }

    public static AnalysisResult AnalyzeStructured(
        string filePath,
        string productName,
        string productVersion,
        string actionName,
        int actionType,
        string target)
    {
        var result = new AnalysisResult
        {
            FilePath = filePath,
            ProductName = productName,
            ProductVersion = productVersion,
            ActionName = actionName,
            ActionType = actionType,
            TargetPath = target,
            Risk = RiskStatus.Unknown,
            Acl = AclStatus.Unknown,
            Verification = VerificationStatus.NotVerified
        };

        var output = new StringBuilder();
        output.AppendLine();
        output.AppendLine("========== ACL & RISK ANALYSIS ==========");
        output.AppendLine($"CustomAction : {actionName}");

        var match = Regex.Match(
            target,
            @"(?:^|\s)-File\s+(?:""([^""]+)""|'([^']+)'|(\S+))",
            RegexOptions.IgnoreCase);

        if (!match.Success)
        {
            output.AppendLine("Reason : Supported PowerShell -File path not found.");
            result.Evidence = output.ToString();
            return result;
        }

        string scriptPath = match.Groups[1].Success
            ? match.Groups[1].Value
            : match.Groups[2].Success
                ? match.Groups[2].Value
                : match.Groups[3].Value;

        output.AppendLine($"Script Path : {scriptPath}");

        if (!Path.IsPathFullyQualified(scriptPath) ||
            !File.Exists(scriptPath))
        {
            output.AppendLine("Reason : Script path missing or unresolved.");
            result.Evidence = output.ToString();
            return result;
        }

        bool elevatedCandidate =
            (actionType & 1024) != 0 &&
            (actionType & 2048) != 0;

        // 스크립트 파일 자체의 ACL 검사
        AclCheck fileAcl = CheckAcl(scriptPath, false, output);

        // 스크립트가 위치한 모든 상위 디렉터리의 ACL 검사
        AclCheck folderAcl = CheckDirectoryChain(
            Path.GetDirectoryName(scriptPath),
            output);

        bool writable =
            fileAcl == AclCheck.Writable ||
            folderAcl == AclCheck.Writable;

        bool unknown =
            fileAcl == AclCheck.Unknown ||
            folderAcl == AclCheck.Unknown;

        // 확인된 쓰기 권한은 다른 ACL 검사 결과가 불확실해도 유지
        result.Acl = writable
            ? AclStatus.Detected
            : unknown
                ? AclStatus.Unknown
                : AclStatus.NotConfirmed;

        // 고권한 실행 경로와 사용자 쓰기 권한이 확인되면 POTENTIAL
        result.Risk = elevatedCandidate && writable
            ? RiskStatus.Potential
            : unknown
                ? RiskStatus.Unknown
                : RiskStatus.ReviewRequired;

        output.AppendLine();
        output.AppendLine($"Elevated Candidate : {elevatedCandidate}");
        output.AppendLine($"User Writable      : {result.Acl}");
        output.AppendLine($"Risk Status        : {result.Risk}");
        output.AppendLine("Verification       : NOT VERIFIED");

        output.AppendLine();
        output.AppendLine("========== PRE-INSTALL SECURITY REVIEW ==========");

        if (result.Risk == RiskStatus.Potential)
        {
            output.AppendLine("Assessment : POTENTIAL PRIVILEGE RISK");
            output.AppendLine();
            output.AppendLine("[Risk Explanation]");
            output.AppendLine("The MSI contains a Deferred + NoImpersonate CustomAction.");
            output.AppendLine("The referenced script or its parent directory has");
            output.AppendLine("write permissions granted to a broad user group.");
            output.AppendLine("If the action runs with elevated privileges,");
            output.AppendLine("modified script content may execute with those privileges.");

            output.AppendLine();
            output.AppendLine("[Recommended Actions]");
            output.AppendLine("1. Move the script to a protected installation directory.");
            output.AppendLine("2. Restrict write permissions for non-administrative users.");
            output.AppendLine("3. Verify the integrity of scripts before elevated execution.");
            output.AppendLine("4. Re-run MSI and ACL analysis after remediation.");

            output.AppendLine();
            output.AppendLine("[Important Limitation]");
            output.AppendLine("POTENTIAL does not confirm unauthorized privilege escalation.");
            output.AppendLine("Actual execution conditions require separate verification.");
        }
        else if (result.Acl == AclStatus.Unknown)
        {
            output.AppendLine("Assessment : MANUAL REVIEW REQUIRED");
            output.AppendLine("Reason : One or more ACL checks could not be completed.");
            output.AppendLine("Action : Verify effective permissions manually.");
        }
        else
        {
            output.AppendLine("Assessment : NO MATCHING POTENTIAL RISK CONFIRMED");
            output.AppendLine("No matching elevated and user-writable script path");
            output.AppendLine("was confirmed by the current analysis rules.");
            output.AppendLine("This does not guarantee that the MSI is secure.");
        }

        result.Evidence = output.ToString();
        return result;
    }

    // 대상 폴더부터 최상위 디렉터리까지 ACL을 순차적으로 검사
    private static AclCheck CheckDirectoryChain(
        string? folder,
        StringBuilder output)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return AclCheck.Unknown;

        bool writableFound = false;
        bool unknownFound = false;

        string? current = Path.GetFullPath(folder);

        while (!string.IsNullOrEmpty(current))
        {
            AclCheck check = CheckAcl(
                current,
                true,
                output);

            if (check == AclCheck.Writable)
                writableFound = true;

            if (check == AclCheck.Unknown)
                unknownFound = true;

            string? parent = Directory.GetParent(current)?.FullName;

            if (string.Equals(
                current,
                parent,
                StringComparison.OrdinalIgnoreCase))
                break;

            current = parent;
        }

        // 하나라도 쓰기 권한이 확인되면 잠재적 쓰기 경로로 분류
        if (writableFound)
            return AclCheck.Writable;

        if (unknownFound)
            return AclCheck.Unknown;

        return AclCheck.NotWritable;
    }

    
    
    // Generic 권한을 Windows 파일 시스템의 개별 권한으로 변환
    private static FileSystemRights MapGenericRights(
        FileSystemRights originalRights)
    {
        const uint GenericRead = 0x80000000;
        const uint GenericWrite = 0x40000000;
        const uint GenericExecute = 0x20000000;
        const uint GenericAll = 0x10000000;

        const uint GenericMask = 0xF0000000;

        uint rawRights =
            unchecked((uint)(int)originalRights);

        // 기존 명시적 권한은 유지
        uint mappedRights = rawRights & ~GenericMask;

        // Windows 파일 시스템 표준 권한 매핑
        if ((rawRights & GenericRead) != 0)
            mappedRights |= 0x00120089;

        if ((rawRights & GenericWrite) != 0)
            mappedRights |= 0x00120116;

        if ((rawRights & GenericExecute) != 0)
            mappedRights |= 0x001200A0;

        if ((rawRights & GenericAll) != 0)
            mappedRights |= 0x001F01FF;

        return (FileSystemRights)unchecked((int)mappedRights);
    }

    
    
    // 파일 및 디렉터리의 세부 ACL 권한과 Generic 권한 검사
    private static AclCheck CheckAcl(
        string path, bool directory, StringBuilder output)
    {
        output.AppendLine();
        output.AppendLine(directory
            ? $"[DIRECTORY ACL] {path}"
            : $"[FILE ACL] {path}");

        try
        {
            FileSystemSecurity security = directory
                ? new DirectoryInfo(path).GetAccessControl()
                : new FileInfo(path).GetAccessControl();

            var rules = security.GetAccessRules(
                true, true, typeof(SecurityIdentifier));

            bool allowCreateFile = false;
            bool allowModify = false;
            bool allowDelete = false;
            bool allowCreateDirectory = false;
            bool allowDeleteChildren = false;
            bool allowChangePermission = false;

            bool denyFound = false;
            bool genericFound = false;

            // Windows Generic 권한 비트 정의
            const uint GenericAll = 0x10000000;
            const uint GenericExecute = 0x20000000;
            const uint GenericWrite = 0x40000000;
            const uint GenericRead = 0x80000000;

            const uint GenericMask =
                GenericAll | GenericExecute |
                GenericWrite | GenericRead;

            foreach (FileSystemAccessRule rule in rules)
            {
                string sid = rule.IdentityReference.Value;

                if (Array.IndexOf(BroadGroupSids, sid) < 0)
                    continue;

                
                // 상속 전용 규칙은 현재 객체에 직접 적용되지 않음
                if ((rule.PropagationFlags &
                     PropagationFlags.InheritOnly) != 0)
                {
                    output.AppendLine(
                        $"SID: {sid} | {rule.AccessControlType}");

                    output.AppendLine(
                        $"Original Rights: {rule.FileSystemRights}");

                    output.AppendLine(
                        "ACL Rule: INHERIT ONLY / SKIPPED");

                    continue;
                }

                uint rawRights =
                    unchecked((uint)(int)rule.FileSystemRights);

                uint genericRights = rawRights & GenericMask;

                // Generic 권한을 개별 파일 시스템 권한으로 변환
                FileSystemRights rights =
                    MapGenericRights(rule.FileSystemRights);

                if (genericRights != 0)
                {
                    genericFound = true;

                    output.AppendLine(
                        $"SID: {sid} | {rule.AccessControlType}");

                    output.AppendLine(
                        $"Generic Rights: 0x{genericRights:X8}");

                    output.AppendLine(
                        $"Original Rights: {rule.FileSystemRights}");

                    output.AppendLine(
                        $"Mapped Rights: {rights}");

                    output.AppendLine(
                        $"Inherited: {rule.IsInherited}");
                }

                FileSystemRights createFileMask =
                    FileSystemRights.CreateFiles;

                FileSystemRights modifyMask = directory
                    ? FileSystemRights.WriteAttributes |
                      FileSystemRights.WriteExtendedAttributes
                    : FileSystemRights.WriteData |
                      FileSystemRights.AppendData |
                      FileSystemRights.WriteAttributes |
                      FileSystemRights.WriteExtendedAttributes;

                FileSystemRights deleteMask =
                    FileSystemRights.Delete;

                FileSystemRights createDirectoryMask =
                    FileSystemRights.CreateDirectories;

                FileSystemRights deleteChildrenMask =
                    FileSystemRights.DeleteSubdirectoriesAndFiles;

                FileSystemRights permissionMask =
                    FileSystemRights.ChangePermissions |
                    FileSystemRights.TakeOwnership;

                bool createFile =
                    directory &&
                    (rights & createFileMask) != 0;

                bool modify =
                    (rights & modifyMask) != 0;

                bool delete =
                    (rights & deleteMask) != 0;

                bool createDirectory =
                    directory &&
                    (rights & createDirectoryMask) != 0;

                bool deleteChildren =
                    directory &&
                    (rights & deleteChildrenMask) != 0;

                bool changePermission =
                    (rights & permissionMask) != 0;

                bool hasRelevantPermission =
                    createFile || modify || delete ||
                    createDirectory || deleteChildren ||
                    changePermission;

                if (!hasRelevantPermission)
                    continue;

                output.AppendLine(
                    $"SID: {sid} | {rule.AccessControlType}");

                output.AppendLine(
                    $"Original Rights: {rule.FileSystemRights}");

                output.AppendLine(
                    $"Inherited: {rule.IsInherited}");

                if (rule.AccessControlType == AccessControlType.Deny)
                {
                    denyFound = true;
                    continue;
                }

                allowCreateFile |= createFile;
                allowModify |= modify;
                allowDelete |= delete;
                allowCreateDirectory |= createDirectory;
                allowDeleteChildren |= deleteChildren;
                allowChangePermission |= changePermission;
            }

            output.AppendLine();
            output.AppendLine("[PERMISSION BREAKDOWN]");

            if (directory)
            {
                output.AppendLine(
                    $"Create File       : {allowCreateFile}");

                output.AppendLine(
                    $"Modify Metadata   : {allowModify}");

                output.AppendLine(
                    $"Delete Directory  : {allowDelete}");

                output.AppendLine(
                    $"Create Directory  : {allowCreateDirectory}");

                output.AppendLine(
                    $"Delete Children   : {allowDeleteChildren}");
            }
            else
            {
                output.AppendLine(
                    $"Modify File       : {allowModify}");

                output.AppendLine(
                    $"Delete File       : {allowDelete}");
            }

            output.AppendLine(
                $"Change Permission : {allowChangePermission}");

            output.AppendLine(
                $"Deny Rule Found   : {denyFound}");

            output.AppendLine(
                $"Generic Rights Found : {genericFound}");

            // 명시적인 Deny 규칙은 별도 검토
            if (denyFound)
            {
                output.AppendLine(
                    "ACL Assessment : DENY CONFLICT / REVIEW REQUIRED");

                return AclCheck.Unknown;
            }

            // 명시적으로 확인된 변경 권한은 유지
            bool writable =
                allowCreateFile ||
                allowModify ||
                allowDelete ||
                allowDeleteChildren ||
                allowChangePermission;

            if (writable)
            {
                output.AppendLine(
                    "ACL Assessment : MODIFICATION PERMISSION DETECTED");

                return AclCheck.Writable;
            }


            output.AppendLine(
                "ACL Assessment : NO MATCHING MODIFICATION PERMISSION");

            return AclCheck.NotWritable;
        }
        catch (Exception ex)
        {
            output.AppendLine($"ACL Error: {ex.Message}");
            return AclCheck.Unknown;
        }
    }

}