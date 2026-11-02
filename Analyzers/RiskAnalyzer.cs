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

        AclCheck fileAcl = CheckAcl(scriptPath, false, output);

        string? folder = Path.GetDirectoryName(scriptPath);

        AclCheck folderAcl = folder == null
            ? AclCheck.Unknown
            : CheckAcl(folder, true, output);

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

            bool allowWrite = false;
            bool denyWrite = false;

            foreach (FileSystemAccessRule rule in rules)
            {
                string sid = rule.IdentityReference.Value;

                if (Array.IndexOf(BroadGroupSids, sid) < 0)
                    continue;

                // 읽기/실행 권한과 겹치는 복합 권한 비트를 제외하고
                // 실제 파일 변경에 관련된 권한만 검사
                const FileSystemRights writeMask =
                    FileSystemRights.WriteData |
                    FileSystemRights.AppendData |
                    FileSystemRights.WriteExtendedAttributes |
                    FileSystemRights.WriteAttributes |
                    FileSystemRights.Delete |
                    FileSystemRights.DeleteSubdirectoriesAndFiles |
                    FileSystemRights.ChangePermissions |
                    FileSystemRights.TakeOwnership;

                bool writeRight =
                    (rule.FileSystemRights & writeMask) != 0;

                if (!writeRight)
                    continue;

                output.AppendLine(
                    $"SID: {sid} | {rule.AccessControlType} | {rule.FileSystemRights}");

                if (rule.AccessControlType == AccessControlType.Allow)
                    allowWrite = true;

                if (rule.AccessControlType == AccessControlType.Deny)
                    denyWrite = true;
            }

            output.AppendLine($"Allow Write : {allowWrite}");
            output.AppendLine($"Deny Write  : {denyWrite}");

            if (denyWrite)
                return AclCheck.Unknown;

            return allowWrite
                ? AclCheck.Writable
                : AclCheck.NotWritable;
        }
        catch (Exception ex)
        {
            output.AppendLine($"ACL Error: {ex.Message}");
            return AclCheck.Unknown;
        }
    }
}



