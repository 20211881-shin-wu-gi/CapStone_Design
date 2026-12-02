using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace MSIRiskAnalyzer;

// MSI Binary DLL의 실제 로드 증거
public sealed class MsiBinaryRuntimeMatch
{
    public string MsiProcessGuid { get; set; } = "";
    public string ProcessGuid { get; set; } = "";
    public string ParentProcessGuid { get; set; } = "";
    public string ProcessImage { get; set; } = "";
    public string ProcessChain { get; set; } = "";
    public string RuntimeUser { get; set; } = "";
    public int? ProcessId { get; set; }
    public string LoadedDllPath { get; set; } = "";
    public string RuntimeSha256 { get; set; } = "";
    public string ExpectedSha256 { get; set; } = "";
    public long? EventRecordId { get; set; }
    public DateTimeOffset? TimestampUtc { get; set; }
}

// MSI Binary DLL 런타임 검증 결과
public sealed class MsiBinaryRuntimeEvidenceResult
{
    public string Status { get; set; } = "NOT VERIFIED";
    public bool Verified { get; set; }
    public string ActionName { get; set; } = "";
    public string BinaryName { get; set; } = "";
    public string ExpectedSha256 { get; set; } = "";
    public int CandidateProcessCount { get; set; }
    public int DescendantProcessCount { get; set; }
    public int RuntimeLoadCount { get; set; }
    public List<MsiBinaryRuntimeMatch> Matches { get; set; } = new();
    public List<string> Evidence { get; set; } = new();
    public string Reason { get; set; } = "";
}

// MSI Binary 정적 분석과 Sysmon 프로세스 계보 증거 연결
public static class MsiBinaryRuntimeEvidenceAnalyzer
{
    private static readonly Regex Sha256Pattern = new(
        @"(?:^|[,;])\s*SHA256=([A-Fa-f0-9]{64})(?=$|[,;])",
        RegexOptions.IgnoreCase |
        RegexOptions.CultureInvariant);

    public static MsiBinaryRuntimeEvidenceResult Analyze(
        MsiBinaryReferenceResult binary,
        SysmonCollectionResult collection)
    {
        ArgumentNullException.ThrowIfNull(binary);
        ArgumentNullException.ThrowIfNull(collection);

        var result = new MsiBinaryRuntimeEvidenceResult
        {
            ActionName = binary.ActionName,
            BinaryName = binary.BinaryName,
            ExpectedSha256 = binary.ContentSha256
        };

        // DLL Binary CustomAction만 분석
        if (binary.BaseType != 1)
        {
            Complete(
                result,
                "NOT APPLICABLE",
                "DLL Binary CustomAction 유형이 아닙니다.");

            return result;
        }

        // 정적 Binary 분석 결과 확인
        if (binary.Status != MsiBinaryReferenceStatus.ReferenceFound ||
            !binary.ContentAnalyzed ||
            !binary.IsDllImage ||
            !IsValidSha256(binary.ContentSha256))
        {
            Complete(
                result,
                "INSUFFICIENT EVIDENCE",
                "MSI Binary DLL의 유효한 SHA-256 증거가 없습니다.");

            return result;
        }

        // Sysmon Event ID 1의 프로세스 생성 기록 구성
        var processEvents = collection.Events
            .Where(e =>
                e.EventId == 1 &&
                !string.IsNullOrWhiteSpace(e.ProcessGuid) &&
                !string.IsNullOrWhiteSpace(e.Image))
            .GroupBy(
                e => e.ProcessGuid,
                StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var processMap = processEvents.ToDictionary(
            e => e.ProcessGuid,
            e => e,
            StringComparer.OrdinalIgnoreCase);

        // SYSTEM msiexec 프로세스 확인
        var msiProcesses = processEvents
            .Where(e =>
                Path.GetFileName(e.Image)
                    .Equals(
                        "msiexec.exe",
                        StringComparison.OrdinalIgnoreCase) &&
                IsSystemAccount(e.User))
            .ToList();

        result.CandidateProcessCount = msiProcesses.Count;

        if (msiProcesses.Count == 0)
        {
            Complete(
                result,
                "INSUFFICIENT EVIDENCE",
                "SYSTEM msiexec 프로세스 생성 증거를 찾지 못했습니다.");

            return result;
        }

        var msiGuids = new HashSet<string>(
            msiProcesses.Select(e => e.ProcessGuid),
            StringComparer.OrdinalIgnoreCase);

        // SYSTEM msiexec 및 자식·후손 프로세스의 계보 연결
        var relatedProcesses = new Dictionary<string, string>(
            StringComparer.OrdinalIgnoreCase);

        foreach (var process in processEvents)
        {
            if (!IsSystemAccount(process.User))
                continue;

            string msiGuid = FindMsiAncestor(
                process,
                processMap,
                msiGuids);

            if (!string.IsNullOrWhiteSpace(msiGuid))
            {
                relatedProcesses[process.ProcessGuid] = msiGuid;
            }
        }

        result.DescendantProcessCount =
            relatedProcesses.Count(x => !msiGuids.Contains(x.Key));

        // SYSTEM MSI 계보에 속하는 프로세스의 DLL 로드 확인
        var loadEvents = collection.Events
            .Where(e =>
                e.EventId == 7 &&
                !string.IsNullOrWhiteSpace(e.ProcessGuid) &&
                relatedProcesses.ContainsKey(e.ProcessGuid) &&
                !string.IsNullOrWhiteSpace(e.ImageLoaded) &&
                IsSystemAccount(e.User) &&
                processMap.TryGetValue(
                    e.ProcessGuid,
                    out var process) &&
                string.Equals(
                    process.Image,
                    e.Image,
                    StringComparison.OrdinalIgnoreCase))
            .ToList();

        result.RuntimeLoadCount = loadEvents.Count;

        if (loadEvents.Count == 0)
        {
            Complete(
                result,
                "INSUFFICIENT EVIDENCE",
                "SYSTEM msiexec의 자식 또는 후손 프로세스에서 DLL 로드 증거를 찾지 못했습니다.");

            return result;
        }

        // 런타임 DLL 해시와 MSI Binary 해시 비교
        foreach (var item in loadEvents)
        {
            string runtimeHash = ExtractSha256(item.Hashes);

            if (string.IsNullOrWhiteSpace(runtimeHash))
                continue;

            var process = processMap[item.ProcessGuid];

            string msiGuid = relatedProcesses[item.ProcessGuid];

            result.Matches.Add(new MsiBinaryRuntimeMatch
            {
                MsiProcessGuid = msiGuid,
                ProcessGuid = item.ProcessGuid,
                ParentProcessGuid = process.ParentProcessGuid,
                ProcessImage = process.Image,
                ProcessChain = BuildProcessChain(
                    process,
                    processMap,
                    msiGuids),
                RuntimeUser = item.User,
                ProcessId = process.ProcessId,
                LoadedDllPath = item.ImageLoaded,
                RuntimeSha256 = runtimeHash,
                ExpectedSha256 = binary.ContentSha256,
                EventRecordId = item.RecordId,
                TimestampUtc = item.TimestampUtc
            });
        }

        if (result.Matches.Count == 0)
        {
            Complete(
                result,
                "INSUFFICIENT EVIDENCE",
                "DLL 로드 이벤트에서 유효한 SHA-256을 확인하지 못했습니다.");

            return result;
        }

        // 하나 이상의 동일 해시 증거가 있어야 검증 성공
        bool hashMatched = result.Matches.Any(m =>
            string.Equals(
                m.RuntimeSha256,
                binary.ContentSha256,
                StringComparison.OrdinalIgnoreCase));

        if (hashMatched)
        {
            result.Verified = true;
            result.Status = "DLL LOAD VERIFIED";

            result.Reason =
                "SYSTEM msiexec의 자식 또는 후손 프로세스에서 " +
                "DLL 로드가 확인되었으며 MSI Binary와 런타임 " +
                "DLL SHA-256이 일치합니다.";

            result.Evidence.Add(
                "SYSTEM msiexec 프로세스 생성 증거 확인");

            result.Evidence.Add(
                "ParentProcessGuid 기반 프로세스 계보 연결 확인");

            result.Evidence.Add(
                "SYSTEM 후손 프로세스의 Event ID 7 DLL 로드 확인");

            result.Evidence.Add(
                "MSI Binary와 런타임 DLL SHA-256 일치");

            foreach (var match in result.Matches.Where(m =>
                string.Equals(
                    m.RuntimeSha256,
                    binary.ContentSha256,
                    StringComparison.OrdinalIgnoreCase)))
            {
                result.Evidence.Add(
                    $"실행 경로: {match.ProcessChain}");

                result.Evidence.Add(
                    $"로드 DLL: {match.LoadedDllPath}");
            }

            return result;
        }

        Complete(
            result,
            "HASH MISMATCH",
            "런타임 DLL 해시가 MSI Binary 해시와 일치하지 않습니다.");

        return result;
    }

    // SYSTEM msiexec의 조상 GUID 탐색
    private static string FindMsiAncestor(
        SysmonEventInfo process,
        IReadOnlyDictionary<string, SysmonEventInfo> processMap,
        HashSet<string> msiGuids)
    {
        if (msiGuids.Contains(process.ProcessGuid))
            return process.ProcessGuid;

        var visited = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        string parentGuid = process.ParentProcessGuid;

        while (!string.IsNullOrWhiteSpace(parentGuid) &&
               visited.Add(parentGuid))
        {
            if (msiGuids.Contains(parentGuid))
                return parentGuid;

            if (!processMap.TryGetValue(
                    parentGuid,
                    out var parent))
                return "";

            // 계보 중간에 SYSTEM이 아닌 프로세스가 있으면 제외
            if (!IsSystemAccount(parent.User))
                return "";

            parentGuid = parent.ParentProcessGuid;
        }

        return "";
    }

    // 프로세스 계보 문자열 구성
    private static string BuildProcessChain(
        SysmonEventInfo process,
        IReadOnlyDictionary<string, SysmonEventInfo> processMap,
        HashSet<string> msiGuids)
    {
        var names = new List<string>();

        var visited = new HashSet<string>(
            StringComparer.OrdinalIgnoreCase);

        var current = process;

        names.Add(Path.GetFileName(current.Image));
        visited.Add(current.ProcessGuid);

        while (!string.IsNullOrWhiteSpace(
                   current.ParentProcessGuid))
        {
            string parentGuid = current.ParentProcessGuid;

            if (!visited.Add(parentGuid))
                break;

            if (!processMap.TryGetValue(
                    parentGuid,
                    out var parent))
                break;

            if (!IsSystemAccount(parent.User))
                break;

            names.Add(Path.GetFileName(parent.Image));

            if (msiGuids.Contains(parentGuid))
                break;

            current = parent;
        }

        names.Reverse();

        return string.Join(" -> ", names);
    }

    // SHA-256 형식 확인
    private static bool IsValidSha256(string? value)
    {
        return !string.IsNullOrWhiteSpace(value) &&
               Regex.IsMatch(
                   value,
                   @"\A[A-Fa-f0-9]{64}\z",
                   RegexOptions.CultureInvariant);
    }

    // Sysmon Hashes 필드에서 SHA-256 추출
    private static string ExtractSha256(string? hashes)
    {
        if (string.IsNullOrWhiteSpace(hashes))
            return "";

        var match = Sha256Pattern.Match(hashes);

        return match.Success
            ? match.Groups[1].Value.ToUpperInvariant()
            : "";
    }

    // SYSTEM 계정 판별
    private static bool IsSystemAccount(string? user)
    {
        if (string.IsNullOrWhiteSpace(user))
            return false;

        return user.Equals(
                   "SYSTEM",
                   StringComparison.OrdinalIgnoreCase) ||
               user.EndsWith(
                   @"\SYSTEM",
                   StringComparison.OrdinalIgnoreCase);
    }

    // 검증 결과와 사유 기록
    private static void Complete(
        MsiBinaryRuntimeEvidenceResult result,
        string status,
        string reason)
    {
        result.Status = status;
        result.Verified = false;
        result.Reason = reason;
        result.Evidence.Add(reason);
    }
}