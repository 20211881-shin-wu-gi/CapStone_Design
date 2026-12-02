using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace MSIRiskAnalyzer;

public enum MsiBinaryReferenceStatus
{
    NotApplicable,
    TableMissing,
    EmptyReference,
    ReferenceFound,
    ReferenceNotFound
}

public enum MsiBinaryContentStatus
{
    NotAnalyzed,
    NotApplicable,
    PeExecutable,
    PeDll,
    InvalidPe,
    ReadFailed,
    SizeLimitExceeded
}

public sealed class MsiBinaryReferenceResult
{
    public string ActionName { get; set; } = "";
    public string BinaryName { get; set; } = "";
    public int BaseType { get; set; }

    public MsiBinaryReferenceStatus Status { get; set; }

    public bool ReferenceVerified =>
        Status == MsiBinaryReferenceStatus.ReferenceFound;

    public MsiBinaryContentStatus ContentStatus { get; set; }
        = MsiBinaryContentStatus.NotAnalyzed;

    public bool ContentAnalyzed { get; set; }
    public bool IsPeImage { get; set; }
    public bool IsDllImage { get; set; }

    public ushort? Machine { get; set; }
    public ushort? PeCharacteristics { get; set; }

    public long ContentSize { get; set; }
    public string ContentSha256 { get; set; } = "";
    public string ContentAnalysisReason { get; set; } = "";

    // 정적 바이너리 분석은 실행 검증을 의미하지 않음
    public bool BinaryContentVerified => ContentAnalyzed;
    public bool RuntimePathVerified => false;
    public bool RuntimeExecutionVerified => false;
}

public sealed class MsiBinaryResourceInfo
{
    public string Name { get; init; } = "";
    public MsiBinaryContentStatus Status { get; init; }
    public bool IsPeImage { get; init; }
    public bool IsDllImage { get; init; }
    public ushort? Machine { get; init; }
    public ushort? Characteristics { get; init; }
    public long Size { get; init; }
    public string Sha256 { get; init; } = "";
    public string Reason { get; init; } = "";
}

public sealed class MsiBinaryInventory
{
    private readonly HashSet<string> names;

    private readonly Dictionary<string, MsiBinaryResourceInfo> resources;

    public bool TableExists { get; }
    public int Count => names.Count;

    public MsiBinaryInventory(
        bool tableExists,
        IEnumerable<string> binaryNames)
    {
        TableExists = tableExists;

        names = new HashSet<string>(
            binaryNames,
            StringComparer.Ordinal);

        resources = new Dictionary<string, MsiBinaryResourceInfo>(
            StringComparer.Ordinal);
    }

    internal MsiBinaryInventory(
        bool tableExists,
        IEnumerable<MsiBinaryResourceInfo> items)
    {
        TableExists = tableExists;

        resources = items.ToDictionary(
            x => x.Name,
            StringComparer.Ordinal);

        names = new HashSet<string>(
            resources.Keys,
            StringComparer.Ordinal);
    }

    public bool Contains(string name) => names.Contains(name);

    public bool TryGet(
        string name,
        out MsiBinaryResourceInfo? resource)
    {
        bool found = resources.TryGetValue(name, out var item);
        resource = item;
        return found;
    }
}

public static class MsiBinaryAnalyzer
{
    private const int MaxBinarySize = 64 * 1024 * 1024;
    private const int BufferSize = 8192;
    private const ushort ImageFileDll = 0x2000;

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiDatabaseOpenViewW")]
    private static extern uint MsiDatabaseOpenView(
        IntPtr database, string query, out IntPtr view);

    [DllImport("msi.dll")]
    private static extern uint MsiViewExecute(
        IntPtr view, IntPtr record);

    [DllImport("msi.dll")]
    private static extern uint MsiViewFetch(
        IntPtr view, out IntPtr record);

    [DllImport("msi.dll", CharSet = CharSet.Unicode,
        EntryPoint = "MsiRecordGetStringW")]
    private static extern uint MsiRecordGetString(
        IntPtr record,
        uint field,
        StringBuilder value,
        ref uint length);

    [DllImport("msi.dll")]
    private static extern uint MsiRecordReadStream(
        IntPtr record,
        uint field,
        byte[] buffer,
        ref uint bytes);

    [DllImport("msi.dll")]
    private static extern uint MsiViewClose(IntPtr view);

    [DllImport("msi.dll")]
    private static extern uint MsiCloseHandle(IntPtr handle);

    public static MsiBinaryInventory Read(IntPtr database)
    {
        bool exists = MsiDatabaseReader.TableExists(
            database, "Binary");

        if (!exists)
            return new MsiBinaryInventory(
                false, Array.Empty<MsiBinaryResourceInfo>());

        var results = new List<MsiBinaryResourceInfo>();

        IntPtr view = IntPtr.Zero;

        try
        {
            uint status = MsiDatabaseOpenView(
                database,
                "SELECT `Name`, `Data` FROM `Binary`",
                out view);

            if (status != 0)
                return new MsiBinaryInventory(true, results);

            status = MsiViewExecute(view, IntPtr.Zero);

            if (status != 0)
                return new MsiBinaryInventory(true, results);

            while (true)
            {
                IntPtr record = IntPtr.Zero;

                status = MsiViewFetch(view, out record);

                if (status != 0)
                    break;

                try
                {
                    var nameBuffer = new StringBuilder(4096);
                    uint length = 4095;

                    if (MsiRecordGetString(
                        record, 1, nameBuffer, ref length) != 0)
                        continue;

                    string name = nameBuffer.ToString();

                    if (string.IsNullOrWhiteSpace(name))
                        continue;

                    results.Add(ReadResource(record, name));
                }
                finally
                {
                    if (record != IntPtr.Zero)
                        MsiCloseHandle(record);
                }
            }
        }
        finally
        {
            if (view != IntPtr.Zero)
            {
                MsiViewClose(view);
                MsiCloseHandle(view);
            }
        }

        return new MsiBinaryInventory(true, results);
    }

    private static MsiBinaryResourceInfo ReadResource(
        IntPtr record,
        string name)
    {
        using var stream = new MemoryStream();
        byte[] buffer = new byte[BufferSize];

        try
        {
            while (true)
            {
                uint bytes = (uint)buffer.Length;

                uint status = MsiRecordReadStream(
                    record, 2, buffer, ref bytes);

                if (status != 0)
                    return Failure(name,
                        MsiBinaryContentStatus.ReadFailed,
                        "Binary 스트림 읽기에 실패했습니다.");

                if (bytes == 0)
                    break;

                if (stream.Length + bytes > MaxBinarySize)
                    return Failure(name,
                        MsiBinaryContentStatus.SizeLimitExceeded,
                        "Binary 스트림이 64MB 제한을 초과했습니다.");

                stream.Write(buffer, 0, (int)bytes);
            }

            byte[] data = stream.ToArray();

            string hash = Convert.ToHexString(
                SHA256.HashData(data));

            return AnalyzePe(name, data, hash);
        }
        catch (Exception ex)
        {
            return Failure(name,
                MsiBinaryContentStatus.ReadFailed,
                $"스트림 분석 오류: {ex.GetType().Name}");
        }
    }

    private static MsiBinaryResourceInfo AnalyzePe(
        string name,
        byte[] data,
        string hash)
    {
        if (data.Length < 64 ||
            data[0] != 0x4D ||
            data[1] != 0x5A)
        {
            return new MsiBinaryResourceInfo
            {
                Name = name,
                Status = MsiBinaryContentStatus.InvalidPe,
                Size = data.Length,
                Sha256 = hash,
                Reason = "유효한 DOS MZ 헤더가 없습니다."
            };
        }

        int peOffset = BitConverter.ToInt32(data, 0x3C);

        if (peOffset < 0 ||
            peOffset > data.Length - 24 ||
            data[peOffset] != 0x50 ||
            data[peOffset + 1] != 0x45 ||
            data[peOffset + 2] != 0 ||
            data[peOffset + 3] != 0)
        {
            return new MsiBinaryResourceInfo
            {
                Name = name,
                Status = MsiBinaryContentStatus.InvalidPe,
                Size = data.Length,
                Sha256 = hash,
                Reason = "PE 서명 또는 헤더가 유효하지 않습니다."
            };
        }

        ushort machine = BitConverter.ToUInt16(
            data, peOffset + 4);

        ushort characteristics = BitConverter.ToUInt16(
            data, peOffset + 22);

        bool isDll = (characteristics & ImageFileDll) != 0;

        return new MsiBinaryResourceInfo
        {
            Name = name,
            Status = isDll
                ? MsiBinaryContentStatus.PeDll
                : MsiBinaryContentStatus.PeExecutable,
            IsPeImage = true,
            IsDllImage = isDll,
            Machine = machine,
            Characteristics = characteristics,
            Size = data.Length,
            Sha256 = hash,
            Reason = isDll
                ? "PE 헤더에서 DLL 특성을 확인했습니다."
                : "PE 헤더에서 실행 파일 특성을 확인했습니다."
        };
    }

    private static MsiBinaryResourceInfo Failure(
        string name,
        MsiBinaryContentStatus status,
        string reason)
    {
        return new MsiBinaryResourceInfo
        {
            Name = name,
            Status = status,
            Reason = reason
        };
    }

    public static bool UsesBinary(int originalType)
    {
        int baseType = originalType & 0x3F;
        return baseType is 1 or 2 or 5 or 6;
    }

    public static MsiBinaryReferenceResult Analyze(
        CustomActionInfo action,
        MsiBinaryInventory inventory)
    {
        ArgumentNullException.ThrowIfNull(action);
        ArgumentNullException.ThrowIfNull(inventory);

        var result = new MsiBinaryReferenceResult
        {
            ActionName = action.Action,
            BinaryName = action.Source ?? "",
            BaseType = action.Type & 0x3F
        };

        if (!UsesBinary(action.Type))
        {
            result.Status = MsiBinaryReferenceStatus.NotApplicable;
            result.ContentStatus = MsiBinaryContentStatus.NotApplicable;
            return result;
        }

        if (string.IsNullOrWhiteSpace(result.BinaryName))
        {
            result.Status = MsiBinaryReferenceStatus.EmptyReference;
            return result;
        }

        if (!inventory.TableExists)
        {
            result.Status = MsiBinaryReferenceStatus.TableMissing;
            return result;
        }

        if (!inventory.TryGet(
            result.BinaryName, out var resource) ||
            resource == null)
        {
            result.Status = MsiBinaryReferenceStatus.ReferenceNotFound;
            return result;
        }

        result.Status = MsiBinaryReferenceStatus.ReferenceFound;
        result.ContentStatus = resource.Status;
        result.ContentAnalyzed =
            resource.Status is MsiBinaryContentStatus.PeDll
                or MsiBinaryContentStatus.PeExecutable;

        result.IsPeImage = resource.IsPeImage;
        result.IsDllImage = resource.IsDllImage;
        result.Machine = resource.Machine;
        result.PeCharacteristics = resource.Characteristics;
        result.ContentSize = resource.Size;
        result.ContentSha256 = resource.Sha256;
        result.ContentAnalysisReason = resource.Reason;

        // DLL CustomAction과 Binary PE 형식의 불일치는 추가 검토 대상
        if (result.BaseType == 1 &&
            resource.Status == MsiBinaryContentStatus.PeExecutable)
        {
            result.ContentAnalysisReason +=
                " DLL 실행 유형과 PE 실행 파일 형식의 불일치를 검토해야 합니다.";
        }

        return result;
    }
}
