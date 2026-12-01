using System.Drawing;

namespace MSIRiskAnalyzer;

internal static class UiTheme
{
    // 기본 화면 색상
    public static readonly Color Background =
        Color.FromArgb(11, 18, 32);

    public static readonly Color Surface =
        Color.FromArgb(23, 35, 56);

    public static readonly Color SurfaceAlt =
        Color.FromArgb(30, 41, 59);

    public static readonly Color Border =
        Color.FromArgb(51, 65, 85);

    // 텍스트 색상
    public static readonly Color TextPrimary =
        Color.FromArgb(248, 250, 252);

    public static readonly Color TextMuted =
        Color.FromArgb(148, 163, 184);

    // 버튼 및 강조 색상
    public static readonly Color Primary =
        Color.FromArgb(37, 99, 235);

    public static readonly Color Accent =
        Color.FromArgb(96, 165, 250);

    public static readonly Color PrimaryHover =
        Color.FromArgb(29, 78, 216);

    // 분석 상태별 색상
    public static readonly Color Danger =
        Color.FromArgb(248, 113, 113);

    public static readonly Color Potential =
        Color.FromArgb(251, 146, 60);

    public static readonly Color Warning =
        Color.FromArgb(251, 191, 36);

    public static readonly Color Success =
        Color.FromArgb(74, 222, 128);

    public static readonly Color Information =
        Color.FromArgb(96, 165, 250);

    public static readonly Color Neutral =
        Color.FromArgb(148, 163, 184);

    // 공통 여백 및 컨트롤 크기
    public const int SmallSpacing = 8;
    public const int NormalSpacing = 16;
    public const int LargeSpacing = 24;
    public const int ButtonHeight = 40;

    // 컨트롤별 글꼴 생성
    public static Font CreateBodyFont()
        => new("Malgun Gothic", 10);

    public static Font CreateTitleFont()
        => new("Segoe UI", 22, FontStyle.Bold);

    public static Font CreateSectionFont()
        => new("Malgun Gothic", 12, FontStyle.Bold);

    public static Font CreateEvidenceFont()
        => new("Consolas", 10);
}
