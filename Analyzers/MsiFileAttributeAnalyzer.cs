namespace MSIRiskAnalyzer;

// MSI File 테이블의 Attributes 분석 담당
public static class MsiFileAttributeAnalyzer
{
    // MSI File 속성 비트 정의
    private const int ReadOnly = 0x0001;
    private const int Hidden = 0x0002;
    private const int System = 0x0004;
    private const int Vital = 0x0200;
    private const int Checksum = 0x0400;
    private const int PatchAdded = 0x1000;
    private const int Noncompressed = 0x2000;
    private const int Compressed = 0x4000;

    // 현재 지원하는 전체 속성 비트
    private const int KnownAttributeMask =
        ReadOnly |
        Hidden |
        System |
        Vital |
        Checksum |
        PatchAdded |
        Noncompressed |
        Compressed;

    // 개별 File 레코드의 속성 분석
    public static void Analyze(MsiFileInfo file)
    {
        // 이전 분석 결과 초기화
        Reset(file);

        // File Attributes가 명시되지 않은 경우
        if (!file.Attributes.HasValue)
        {
            file.AttributesStatus = "NOT SPECIFIED";

            file.AttributesAnalysisReason =
                "File Attributes가 NULL입니다. " +
                "명시적인 파일 속성값이 존재하지 않습니다.";

            return;
        }

        int attributes = file.Attributes.Value;

        // 잘못된 음수 속성값 검사
        if (attributes < 0)
        {
            file.AttributesStatus = "INVALID";

            file.AttributesAnalysisReason =
                "음수 Attributes 값은 지원하지 않습니다.";

            return;
        }

        // 개별 파일 속성 비트 해석
        file.IsReadOnly =
            (attributes & ReadOnly) != 0;

        file.IsHidden =
            (attributes & Hidden) != 0;

        file.IsSystem =
            (attributes & System) != 0;

        file.IsVital =
            (attributes & Vital) != 0;

        file.IsChecksum =
            (attributes & Checksum) != 0;

        file.IsPatchAdded =
            (attributes & PatchAdded) != 0;

        file.IsNoncompressed =
            (attributes & Noncompressed) != 0;

        file.IsCompressed =
            (attributes & Compressed) != 0;

        // 지원하지 않는 속성 비트 분리
        file.UnknownAttributeBits =
            attributes & ~KnownAttributeMask;

        // 압축 및 비압축 속성 충돌 검사
        if (file.IsCompressed &&
            file.IsNoncompressed)
        {
            file.AttributesStatus = "INVALID";

            file.AttributesAnalysisReason =
                "Compressed와 Noncompressed 속성이 " +
                "동시에 설정되어 있습니다.";

            return;
        }

        // 지원하지 않는 속성 비트가 존재하는 경우
        if (file.UnknownAttributeBits != 0)
        {
            file.AttributesStatus = "PARTIAL";

            file.AttributesAnalysisReason =
                "지원하는 파일 속성은 해석했으나 " +
                $"미지원 속성 비트가 존재합니다: " +
                $"0x{file.UnknownAttributeBits:X}";

            return;
        }

        // 지원하는 속성 비트 해석 완료
        file.AttributesStatus = "ANALYZED";

        file.AttributesAnalysisReason =
            attributes == 0
                ? "명시적으로 설정된 파일 속성 비트가 없습니다."
                : "지원하는 File 속성 비트 해석을 완료했습니다.";
    }

    // 이전 File Attributes 분석 결과 초기화
    private static void Reset(MsiFileInfo file)
    {
        file.AttributesStatus = "NOT ANALYZED";
        file.AttributesAnalysisReason = "";

        file.IsReadOnly = false;
        file.IsHidden = false;
        file.IsSystem = false;
        file.IsVital = false;
        file.IsChecksum = false;
        file.IsPatchAdded = false;
        file.IsNoncompressed = false;
        file.IsCompressed = false;

        file.UnknownAttributeBits = 0;
    }
}
