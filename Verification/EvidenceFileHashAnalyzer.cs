using System;
using System.IO;
using System.Security;
using System.Security.Cryptography;

namespace MSIRiskAnalyzer;

// 증거 파일을 읽기 전용으로 열어 SHA-256 해시를 수집
public static class EvidenceFileHashAnalyzer
{
    // 기본 분석 파일 크기 제한: 512 MiB
    public const long DefaultMaxFileSize =
        512L * 1024 * 1024;

    private const int BufferSize = 128 * 1024;

    public static EvidenceFileHashResult Analyze(
        string? path,
        EvidenceFileKind fileKind = EvidenceFileKind.Unknown,
        long maxFileSize = DefaultMaxFileSize)
    {
        var result = new EvidenceFileHashResult
        {
            FileKind = fileKind,
            FilePath = path ?? "",
            CollectionStartedUtc = DateTimeOffset.UtcNow
        };

        result.Limitations.Add(
            "SHA-256 수집은 현재 읽은 파일 내용에 대한 지문 생성입니다.");

        result.Limitations.Add(
            "기준 해시와 비교하지 않았으므로 무결성을 확정하지 않습니다.");

        result.Limitations.Add(
            "파일의 출처, 진위 및 과거 실행 시점의 내용은 보장하지 않습니다.");

        result.Limitations.Add(
            "경로 검사와 파일 열기 사이의 경쟁 조건을 완전히 제거하지 않습니다.");

        result.Limitations.Add(
            "메타데이터 일치만으로 모든 동시 변경을 탐지할 수 없습니다.");

        try
        {
            if (maxFileSize <= 0)
            {
                return Finish(
                    result,
                    EvidenceFileHashStatus.Failed,
                    "파일 크기 제한 설정이 올바르지 않습니다.");
            }

            if (!TryValidatePath(
                path,
                out string fullPath,
                out EvidenceFileHashStatus pathStatus,
                out string pathReason))
            {
                return Finish(
                    result,
                    pathStatus,
                    pathReason);
            }

            result.FilePath = fullPath;
            result.PathValidated = true;

            // 읽기 전용으로 열고 일반적인 쓰기 및 삭제 공유를 허용하지 않음
            using var stream = new FileStream(
                fullPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                BufferSize,
                FileOptions.SequentialScan);

            long initialLength = stream.Length;

            DateTime initialWriteTime =
                File.GetLastWriteTimeUtc(fullPath);

            result.FileSize = initialLength;

            result.LastWriteTimeUtc =
                new DateTimeOffset(initialWriteTime);

            if (initialLength > maxFileSize)
            {
                return Finish(
                    result,
                    EvidenceFileHashStatus.SizeLimitExceeded,
                    "설정된 최대 파일 크기를 초과했습니다.");
            }

            // 전체 파일을 메모리에 적재하지 않고 순차적으로 해시 계산
            using var hash = IncrementalHash.CreateHash(
                HashAlgorithmName.SHA256);

            byte[] buffer = new byte[BufferSize];

            long totalRead = 0;

            while (true)
            {
                int read = stream.Read(
                    buffer,
                    0,
                    buffer.Length);

                if (read == 0)
                    break;

                totalRead += read;
                result.BytesRead = totalRead;

                if (totalRead > maxFileSize)
                {
                    return Finish(
                        result,
                        EvidenceFileHashStatus.SizeLimitExceeded,
                        "읽기 중 최대 파일 크기를 초과했습니다.");
                }

                hash.AppendData(buffer, 0, read);
            }

            long finalLength = stream.Length;

            DateTime finalWriteTime =
                File.GetLastWriteTimeUtc(fullPath);

            // 수집 전후 크기와 수정 시각 및 실제 읽은 크기 비교
            if (initialLength != finalLength ||
                initialLength != totalRead ||
                initialWriteTime != finalWriteTime)
            {
                return Finish(
                    result,
                    EvidenceFileHashStatus.ChangedDuringRead,
                    "해시 수집 중 파일 변경 가능성이 확인되었습니다.");
            }

            // 해시 계산 후 경로 조건을 다시 확인
            if (!TryValidatePath(
                fullPath,
                out _,
                out _,
                out _))
            {
                return Finish(
                    result,
                    EvidenceFileHashStatus.ChangedDuringRead,
                    "해시 수집 후 경로 상태가 변경되었습니다.");
            }

            result.MetadataConsistent = true;

            result.Sha256 = Convert.ToHexString(
                hash.GetHashAndReset());

            return Finish(
                result,
                EvidenceFileHashStatus.Collected,
                "SHA-256 해시 수집을 완료했습니다.");
        }
        catch (UnauthorizedAccessException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.AccessRestricted,
                "현재 사용자에게 파일 읽기 권한이 없습니다.");
        }
        catch (SecurityException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.AccessRestricted,
                "보안 정책에 의해 파일 접근이 제한되었습니다.");
        }
        catch (FileNotFoundException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.NotFound,
                "대상 파일을 찾을 수 없습니다.");
        }
        catch (DirectoryNotFoundException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.NotFound,
                "대상 파일의 상위 경로를 찾을 수 없습니다.");
        }
        catch (PathTooLongException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.InvalidPath,
                "파일 경로가 너무 깁니다.");
        }
        catch (IOException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.ReadUnavailable,
                "파일 잠금 또는 입출력 문제로 읽을 수 없습니다.");
        }
        catch (ArgumentException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.InvalidPath,
                "파일 경로 형식이 올바르지 않습니다.");
        }
        catch (NotSupportedException)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.UnsupportedPath,
                "지원하지 않는 파일 경로입니다.");
        }
        catch (Exception ex)
        {
            return Finish(
                result,
                EvidenceFileHashStatus.Failed,
                "파일 해시 분석 실패: " + ex.GetType().Name);
        }
        finally
        {
            result.CollectionCompletedUtc =
                DateTimeOffset.UtcNow;
        }
    }

    // 로컬 고정 드라이브의 일반 파일 경로만 허용
    private static bool TryValidatePath(
        string? path,
        out string fullPath,
        out EvidenceFileHashStatus status,
        out string reason)
    {
        fullPath = "";
        status = EvidenceFileHashStatus.InvalidPath;
        reason = "파일 경로가 올바르지 않습니다.";

        if (string.IsNullOrWhiteSpace(path))
            return false;

        // UNC, 장치 경로, 상대 경로 및 드라이브 상대 경로 제외
        if (path.Length < 4 ||
            !char.IsAsciiLetter(path[0]) ||
            path[1] != ':' ||
            path[2] != '\\')
        {
            status = EvidenceFileHashStatus.UnsupportedPath;
            reason = "로컬 드라이브 절대 경로만 지원합니다.";
            return false;
        }

        // ADS, 와일드카드, 제어문자 및 비표준 구분자 제외
        foreach (char c in path.Substring(2))
        {
            if (char.IsControl(c) ||
                c == ':' || c == '*' || c == '?' ||
                c == '"' || c == '<' || c == '>' ||
                c == '|' || c == '/')
            {
                return false;
            }
        }

        string[] segments =
            path.Substring(3).Split('\\');

        foreach (string segment in segments)
        {
            if (string.IsNullOrWhiteSpace(segment) ||
                segment == "." ||
                segment == ".." ||
                segment.EndsWith(".") ||
                segment.EndsWith(" ") ||
                IsReservedName(segment))
            {
                return false;
            }
        }

        fullPath = Path.GetFullPath(path);

        string? root = Path.GetPathRoot(fullPath);

        if (string.IsNullOrWhiteSpace(root))
            return false;

        var drive = new DriveInfo(root);

        if (drive.DriveType != DriveType.Fixed)
        {
            status = EvidenceFileHashStatus.UnsupportedPath;
            reason = "로컬 고정 드라이브만 지원합니다.";
            return false;
        }

        // 루트 및 모든 상위 경로의 재분석 지점 검사
        string current = root;

        FileAttributes rootAttributes =
            File.GetAttributes(current);

        if ((rootAttributes &
             FileAttributes.ReparsePoint) != 0)
        {
            status = EvidenceFileHashStatus.UnsupportedPath;
            reason = "재분석 지점 경로는 지원하지 않습니다.";
            return false;
        }

        for (int i = 0; i < segments.Length; i++)
        {
            current = Path.Combine(
                current,
                segments[i]);

            FileAttributes attributes =
                File.GetAttributes(current);

            if ((attributes &
                 FileAttributes.ReparsePoint) != 0 ||
                (attributes &
                 FileAttributes.Device) != 0)
            {
                status = EvidenceFileHashStatus.UnsupportedPath;
                reason = "재분석 지점 또는 장치 경로를 제외했습니다.";
                return false;
            }

            bool isDirectory =
                (attributes & FileAttributes.Directory) != 0;

            bool isLast =
                i == segments.Length - 1;

            if (isLast && isDirectory)
            {
                status = EvidenceFileHashStatus.UnsupportedPath;
                reason = "디렉터리는 파일 해시 대상이 아닙니다.";
                return false;
            }

            if (!isLast && !isDirectory)
            {
                reason = "상위 경로가 디렉터리가 아닙니다.";
                return false;
            }
        }

        reason = "파일 경로 검사 완료";
        return true;
    }

    // Windows 예약 장치 이름 제외
    private static bool IsReservedName(string segment)
    {
        string name = segment
            .Split('.')[0]
            .TrimEnd()
            .ToUpperInvariant();

        if (name is "CON" or "PRN" or "AUX" or "NUL"
            or "CONIN$" or "CONOUT$")
        {
            return true;
        }

        if (name.Length == 4 &&
            (name.StartsWith("COM") ||
             name.StartsWith("LPT")))
        {
            char number = name[3];

            return (number >= '0' && number <= '9') ||
                number is '\u00B9' or '\u00B2' or '\u00B3';
        }

        return false;
    }

    // 실패 상태에서는 유효한 해시로 사용하지 않도록 초기화
    private static EvidenceFileHashResult Finish(
        EvidenceFileHashResult result,
        EvidenceFileHashStatus status,
        string reason)
    {
        result.Status = status;
        result.Reason = reason;

        if (status != EvidenceFileHashStatus.Collected)
        {
            result.Sha256 = "";
            result.MetadataConsistent = false;
        }

        return result;
    }
}
