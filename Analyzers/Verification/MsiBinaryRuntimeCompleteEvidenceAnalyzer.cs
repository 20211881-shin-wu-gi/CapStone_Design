using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// MSI Binary 실행 증거 통합 검증 결과
public sealed class MsiBinaryRuntimeCompleteResult
{
    public string Status { get; set; } = "NOT VERIFIED";
    public bool Verified { get; set; }

    public bool MsiActionVerified { get; set; }
    public bool SystemIdentityVerified { get; set; }
    public bool JsonHashVerified { get; set; }
    public bool ProcessIdentityVerified { get; set; }
    public bool SysmonLoadVerified { get; set; }

    public MsiBinaryRuntimeEvidenceResult? RuntimeResult { get; set; }

    public string ActionName { get; set; } = "";
    public string Reason { get; set; } = "";
}

// MSI 로그, JSON, Sysmon 증거를 통합 검증
public static class MsiBinaryRuntimeCompleteEvidenceAnalyzer
{
    public static MsiBinaryRuntimeCompleteResult Analyze(
        MsiBinaryReferenceResult binary,
        SysmonCollectionResult collection,
        string msiLogContent,
        string runtimeEvidenceJson)
    {
        ArgumentNullException.ThrowIfNull(binary);
        ArgumentNullException.ThrowIfNull(collection);

        var result = new MsiBinaryRuntimeCompleteResult
        {
            ActionName = string.IsNullOrWhiteSpace(binary.ActionName)
                ? "RunBinaryCanary"
                : binary.ActionName
        };

        // 기존 Sysmon 기반 분석기 실행
        var runtimeResult =
            MsiBinaryRuntimeEvidenceAnalyzer.Analyze(
                binary,
                collection);

        result.RuntimeResult = runtimeResult;

        // MSI 로그에서 CustomAction 시작과 성공 확인
        result.MsiActionVerified =
            VerifyMsiAction(msiLogContent, result.ActionName);

        // JSON 실행 증거 확인
        if (!TryReadEvidence(
                runtimeEvidenceJson,
                out var executed,
                out var isSystem,
                out var userSid,
                out var processId,
                out var assemblyPath,
                out var assemblyHash))
        {
            result.Status = "INSUFFICIENT EVIDENCE";
            result.Reason = "DLL 실행 JSON 증거를 읽을 수 없습니다.";
            return result;
        }

        // SYSTEM SID 및 DLL 실행 여부 확인
        result.SystemIdentityVerified =
            executed &&
            isSystem &&
            string.Equals(
                userSid,
                "S-1-5-18",
                StringComparison.OrdinalIgnoreCase);

        // JSON의 DLL 해시와 MSI Binary 해시 비교
        result.JsonHashVerified =
            IsValidSha256(binary.ContentSha256) &&
            string.Equals(
                assemblyHash,
                binary.ContentSha256,
                StringComparison.OrdinalIgnoreCase);

        // 기존 Sysmon 분석 결과와 JSON 프로세스 정보 연결
        result.SysmonLoadVerified =
            runtimeResult.Verified;

        result.ProcessIdentityVerified =
            runtimeResult.Matches.Any(match =>
                match.ProcessId == processId &&
                IsSamePath(match.LoadedDllPath, assemblyPath) &&
                IsSystem(match.RuntimeUser) &&
                string.Equals(
                    match.RuntimeSha256,
                    binary.ContentSha256,
                    StringComparison.OrdinalIgnoreCase) &&
                match.ProcessChain.Contains(
                    "msiexec.exe",
                    StringComparison.OrdinalIgnoreCase) &&
                match.ProcessChain.Contains(
                    "powershell.exe",
                    StringComparison.OrdinalIgnoreCase));

        // 모든 독립 증거가 일치해야 최종 검증 성공
        bool allVerified =
            result.MsiActionVerified &&
            result.SystemIdentityVerified &&
            result.JsonHashVerified &&
            result.SysmonLoadVerified &&
            result.ProcessIdentityVerified;

        if (allVerified)
        {
            result.Verified = true;
            result.Status = "BINARY RUNTIME EXECUTION VERIFIED";

            result.Reason =
                "MSI CustomAction, SYSTEM SID, DLL SHA-256, " +
                "Sysmon DLL 로드 및 MSI 프로세스 계보가 " +
                "모두 일치합니다.";
        }
        else
        {
            result.Verified = false;

            result.Status =
                !result.JsonHashVerified
                    ? "HASH MISMATCH"
                    : "INSUFFICIENT EVIDENCE";

            result.Reason =
                "모든 실행 증거 조건이 충족되지 않았습니다.";
        }

        return result;
    }

    // MSI 로그에서 CustomAction 시작과 성공 여부 확인
    private static bool VerifyMsiAction(
        string? log,
        string actionName)
    {
        if (string.IsNullOrWhiteSpace(log) ||
            string.IsNullOrWhiteSpace(actionName))
            return false;

        string escaped = Regex.Escape(actionName);

        // CustomAction 시작 로그 확인
        bool started = Regex.IsMatch(
            log,
            @"(?:Doing action:\s*" + escaped +
            @"\b|작업 시작\s+\d{1,2}:\d{2}:\d{2}:\s*" +
            escaped + @"\.)",
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant);

        // 시간의 시, 분, 초를 포함한 성공 로그 확인
        bool succeeded = Regex.IsMatch(
            log,
            @"(?:Action ended\s+\d{1,2}:\d{2}:\d{2}:\s*" +
            escaped +
            @"\.\s*Return value\s*1|작업 끝\s+" +
            @"\d{1,2}:\d{2}:\d{2}:\s*" +
            escaped +
            @"\.\s*반환 값\s*1)",
            RegexOptions.IgnoreCase |
            RegexOptions.CultureInvariant);

        return started && succeeded;
    }
    // JSON 실행 증거 읽기
    private static bool TryReadEvidence(
        string? json,
        out bool executed,
        out bool isSystem,
        out string userSid,
        out int processId,
        out string assemblyPath,
        out string assemblyHash)
    {
        executed = false;
        isSystem = false;
        userSid = "";
        processId = 0;
        assemblyPath = "";
        assemblyHash = "";

        if (string.IsNullOrWhiteSpace(json))
            return false;

        try
        {
            using var document = JsonDocument.Parse(json);

            JsonElement root = document.RootElement;

            if (!TryGetProperty(root, "Executed", out var executedValue) ||
                !TryGetProperty(root, "IsSystem", out var systemValue) ||
                !TryGetProperty(root, "UserSid", out var sidValue) ||
                !TryGetProperty(root, "ProcessId", out var pidValue) ||
                !TryGetProperty(root, "AssemblyPath", out var pathValue) ||
                !TryGetProperty(root, "AssemblySha256", out var hashValue))
            {
                return false;
            }

            if ((executedValue.ValueKind != JsonValueKind.True &&
                 executedValue.ValueKind != JsonValueKind.False) ||
                (systemValue.ValueKind != JsonValueKind.True &&
                 systemValue.ValueKind != JsonValueKind.False) ||
                !pidValue.TryGetInt32(out processId))
            {
                return false;
            }

            executed = executedValue.GetBoolean();
            isSystem = systemValue.GetBoolean();

            userSid = sidValue.GetString() ?? "";
            assemblyPath = pathValue.GetString() ?? "";
            assemblyHash = hashValue.GetString() ?? "";

            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // JSON 속성을 대소문자 구분 없이 검색
    private static bool TryGetProperty(
        JsonElement element,
        string name,
        out JsonElement value)
    {
        foreach (var property in element.EnumerateObject())
        {
            if (string.Equals(
                    property.Name,
                    name,
                    StringComparison.OrdinalIgnoreCase))
            {
                value = property.Value;
                return true;
            }
        }

        value = default;
        return false;
    }

    // DLL 경로 비교
    private static bool IsSamePath(
        string? first,
        string? second)
    {
        return !string.IsNullOrWhiteSpace(first) &&
               !string.IsNullOrWhiteSpace(second) &&
               string.Equals(
                   first.Trim(),
                   second.Trim(),
                   StringComparison.OrdinalIgnoreCase);
    }

    // SYSTEM 계정 확인
    private static bool IsSystem(string? user)
    {
        return !string.IsNullOrWhiteSpace(user) &&
               (user.Equals(
                    "SYSTEM",
                    StringComparison.OrdinalIgnoreCase) ||
                user.EndsWith(
                    @"\SYSTEM",
                    StringComparison.OrdinalIgnoreCase));
    }

    // SHA-256 형식 확인
    private static bool IsValidSha256(string? value)
    {
        return !string.IsNullOrWhiteSpace(value) &&
               Regex.IsMatch(
                   value,
                   @"\A[A-Fa-f0-9]{64}\z");
    }
}
