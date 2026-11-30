using System.Text;

namespace MSIRiskAnalyzer;

// MSI File 분석 결과 출력 담당
public static class MsiFileResultFormatter
{
    // 개별 File 분석 결과 추가
    public static void Append(
        StringBuilder output,
        MsiFileInfo file)
    {
        // File 테이블 원본 정보
        output.AppendLine("[FILE INFORMATION]");

        output.AppendLine(
            $"File Key     : {Display(file.File)}");

        output.AppendLine(
            $"Component Key: {Display(file.ComponentKey)}");

        output.AppendLine(
            $"FileName     : {Display(file.FileName)}");

        output.AppendLine(
            $"File Size    : {file.FileSize?.ToString() ?? "(null)"}");

        output.AppendLine(
            $"Version      : {Display(file.Version)}");

        output.AppendLine(
            $"Language     : {Display(file.Language)}");

        output.AppendLine(
            $"Attributes   : {file.Attributes?.ToString() ?? "(null)"}");

        output.AppendLine(
            $"Attributes Hex: {(file.Attributes.HasValue
                ? $"0x{file.Attributes.Value:X4}"
                : "(null)")}");

        output.AppendLine(
            $"Sequence     : {file.Sequence?.ToString() ?? "(null)"}");

        // 파일명 문자열 분석 결과
        output.AppendLine();
        output.AppendLine("[FILENAME ANALYSIS]");

        output.AppendLine(
            $"FileName Status: {file.FileNameStatus}");

        output.AppendLine(
            $"FileName Reason: {Display(file.FileNameAnalysisReason)}");

        output.AppendLine(
            $"Short File Name: {Display(file.ShortFileName)}");

        output.AppendLine(
            $"Long File Name: {Display(file.LongFileName)}");

        output.AppendLine(
            $"Target File Name: {Display(file.TargetFileName)}");

        // File Attributes 비트 플래그 분석 결과
        output.AppendLine();
        output.AppendLine("[FILE ATTRIBUTES ANALYSIS]");

        output.AppendLine(
            $"Attributes Status: {file.AttributesStatus}");

        output.AppendLine(
            $"Attributes Reason: {Display(file.AttributesAnalysisReason)}");

        // 해석 가능한 속성값이 존재하는 경우에만 출력
        if (file.Attributes.HasValue &&
            file.Attributes.Value >= 0)
        {
            output.AppendLine(
                $"ReadOnly: {file.IsReadOnly}");

            output.AppendLine(
                $"Hidden: {file.IsHidden}");

            output.AppendLine(
                $"System: {file.IsSystem}");

            output.AppendLine(
                $"Vital: {file.IsVital}");

            output.AppendLine(
                $"Checksum: {file.IsChecksum}");

            output.AppendLine(
                $"PatchAdded: {file.IsPatchAdded}");

            output.AppendLine(
                $"Noncompressed: {file.IsNoncompressed}");

            output.AppendLine(
                $"Compressed: {file.IsCompressed}");

            output.AppendLine(
                $"Unknown Attribute Bits: 0x{file.UnknownAttributeBits:X}");
        }
        else
        {
            output.AppendLine(
                "Attribute Flags: NOT AVAILABLE");
        }

        // Component 참조 관계 분석 결과
        output.AppendLine();
        output.AppendLine("[COMPONENT REFERENCE ANALYSIS]");

        output.AppendLine(
            $"Reference Status: {file.ComponentReferenceStatus}");

        output.AppendLine(
            $"Reference Reason: {Display(file.ComponentReferenceReason)}");

        output.AppendLine(
            $"Component ID: {Display(file.ComponentId)}");

        output.AppendLine(
            $"KeyPath Relationship: {file.KeyPathRelationshipStatus}");

        output.AppendLine(
            $"KeyPath Relationship Reason: {Display(file.KeyPathRelationshipReason)}");

        // Directory 참조 관계 분석 결과
        output.AppendLine();
        output.AppendLine("[DIRECTORY REFERENCE ANALYSIS]");

        output.AppendLine(
            $"Directory Key: {Display(file.DirectoryKey)}");

        output.AppendLine(
            $"Reference Status: {file.DirectoryReferenceStatus}");

        output.AppendLine(
            $"Hierarchy Path: {Display(file.DirectoryHierarchyPath)}");

        output.AppendLine(
            $"Hierarchy Depth: {file.DirectoryHierarchyDepth?.ToString() ?? "(not resolved)"}");

        // 예상 설치 파일 경로 분석 결과
        output.AppendLine();
        output.AppendLine("[TARGET PATH ANALYSIS]");

        output.AppendLine(
            $"Target Directory Status: {file.TargetDirectoryStatus}");

        output.AppendLine(
            $"Estimated Target Directory: {DisplayPath(file.EstimatedTargetDirectory)}");

        output.AppendLine(
            $"Target Path Status: {file.TargetPathStatus}");

        output.AppendLine(
            $"Estimated Target Path: {DisplayPath(file.EstimatedTargetPath)}");

        output.AppendLine(
            $"Runtime Path Verification Required: {file.RuntimePathVerificationRequired}");

        output.AppendLine(
            $"Target Path Reason: {Display(file.TargetPathAnalysisReason)}");

        // 실제 파일 존재 및 무결성 검증과 구분
        output.AppendLine(
            "Actual File Existence: NOT VERIFIED");

        output.AppendLine(
            "Actual File Integrity: NOT VERIFIED");

        output.AppendLine(
            new string('-', 40));

        output.AppendLine();
    }

    // 빈 문자열 출력 형식 통일
    private static string Display(string value)
    {
        return string.IsNullOrEmpty(value)
            ? "(none)"
            : value;
    }

    // 미확정 경로 출력 형식 통일
    private static string DisplayPath(string value)
    {
        return string.IsNullOrEmpty(value)
            ? "(not resolved)"
            : value;
    }
}
