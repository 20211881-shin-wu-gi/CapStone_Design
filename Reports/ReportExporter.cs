using System;
using System.IO;
using System.Net;
using System.Text;

namespace MSIRiskAnalyzer;

public static class ReportExporter
{
    // HTML 형식의 분석 보고서 저장
    public static void ExportHtml(
        string savePath,
        string summary,
        string evidence,
        string analysisLimitations = "")
    {
        // 분석 결과를 HTML 코드가 아닌 일반 텍스트로 처리
        string safeSummary = WebUtility.HtmlEncode(summary);
        string safeEvidence = WebUtility.HtmlEncode(evidence);
        string safeLimitations =
            WebUtility.HtmlEncode(
                GetLimitations(analysisLimitations));

        string html = $$"""
        <!DOCTYPE html>
        <html lang="ko">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport"
                  content="width=device-width, initial-scale=1">
            <meta http-equiv="Content-Security-Policy"
                  content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
            <title>MSI Security Analysis Report</title>

            <style>
                * {
                    box-sizing: border-box;
                }

                html {
                    scroll-behavior: smooth;
                }

                body {
                    margin: 0;
                    padding: 32px 20px;
                    background: #f1f5f9;
                    color: #1e293b;
                    font-family: 'Malgun Gothic',
                                 'Segoe UI', Arial, sans-serif;
                    font-size: 14px;
                    line-height: 1.7;
                }

                .container {
                    max-width: 1200px;
                    margin: 0 auto;
                }

                header {
                    background: #0b1220;
                    color: #ffffff;
                    border-radius: 12px;
                    padding: 36px;
                    margin-bottom: 24px;
                    border-top: 5px solid #2563eb;
                }

                .brand {
                    color: #93c5fd;
                    font-size: 12px;
                    font-weight: 700;
                    letter-spacing: 2px;
                }

                h1 {
                    font-size: 32px;
                    line-height: 1.3;
                    margin: 12px 0;
                }

                header p {
                    color: #cbd5e1;
                    margin: 6px 0;
                }

                .header-note {
                    border-top: 1px solid #334155;
                    padding-top: 16px;
                    margin-top: 20px;
                    font-size: 12px;
                    color: #cbd5e1;
                }

                nav {
                    background: #ffffff;
                    border: 1px solid #e2e8f0;
                    border-radius: 10px;
                    padding: 20px 24px;
                    margin-bottom: 24px;
                }

                .nav-title {
                    color: #475569;
                    font-size: 12px;
                    font-weight: 700;
                    letter-spacing: 1px;
                    margin-bottom: 10px;
                }

                .nav-links {
                    display: flex;
                    flex-wrap: wrap;
                    gap: 10px 24px;
                }

                a {
                    color: #1d4ed8;
                    text-decoration: none;
                }

                a:hover {
                    text-decoration: underline;
                }

                a:focus-visible {
                    outline: 2px solid #2563eb;
                    outline-offset: 4px;
                }

                section {
                    background: #ffffff;
                    border: 1px solid #e2e8f0;
                    border-radius: 10px;
                    padding: 28px;
                    margin-bottom: 24px;
                    min-width: 0;
                    scroll-margin-top: 20px;
                }

                .section-number {
                    color: #1d4ed8;
                    font-size: 12px;
                    font-weight: 700;
                    letter-spacing: 1px;
                }

                h2 {
                    font-size: 22px;
                    color: #0f172a;
                    margin: 6px 0 16px;
                    padding-bottom: 14px;
                    border-bottom: 1px solid #e2e8f0;
                }

                .description {
                    color: #475569;
                    font-size: 13px;
                    margin: 0 0 16px;
                }

                pre {
                    white-space: pre-wrap;
                    overflow-wrap: anywhere;
                    word-break: normal;
                    font-family: Consolas,
                                 'Malgun Gothic', monospace;
                    font-size: 13px;
                    line-height: 1.7;
                    background: #f8fafc;
                    border: 1px solid #e2e8f0;
                    border-radius: 6px;
                    color: #1e293b;
                    padding: 20px;
                    margin: 0;
                    max-width: 100%;
                    tab-size: 4;
                }

                .boundary {
                    background: #f8fafc;
                    border-left: 4px solid #64748b;
                    padding: 14px 18px;
                    margin-bottom: 20px;
                    color: #334155;
                    font-size: 13px;
                }

                .back-to-top {
                    display: inline-block;
                    margin-top: 16px;
                    font-size: 12px;
                }

                footer {
                    text-align: center;
                    color: #475569;
                    font-size: 12px;
                    padding: 16px 0 24px;
                }

                @media (max-width: 640px) {
                    body {
                        padding: 12px;
                    }

                    header {
                        padding: 24px 20px;
                    }

                    h1 {
                        font-size: 25px;
                    }

                    section, nav {
                        padding: 18px;
                    }

                    pre {
                        padding: 12px;
                        font-size: 12px;
                    }
                }

                @media (prefers-reduced-motion: reduce) {
                    html {
                        scroll-behavior: auto;
                    }
                }

                @page {
                    size: A4;
                    margin: 15mm;
                }

                @media print {
                    body {
                        background: #ffffff;
                        padding: 0;
                        color: #000000;
                    }

                    .container {
                        max-width: none;
                    }

                    header {
                        background: #ffffff;
                        color: #000000;
                        border: none;
                        border-bottom: 2px solid #334155;
                        border-radius: 0;
                        padding: 0 0 16px;
                    }

                    header p, .brand, .header-note {
                        color: #334155;
                    }

                    nav, .back-to-top {
                        display: none;
                    }

                    section {
                        border: none;
                        padding: 0;
                        margin-bottom: 20px;
                        break-inside: auto;
                    }

                    h2 {
                        break-after: avoid;
                    }

                    pre {
                        background: #ffffff;
                        color: #000000;
                        border: none;
                        padding: 0;
                        font-size: 9pt;
                        break-inside: auto;
                    }

                    footer {
                        color: #475569;
                    }
                }
            </style>
        </head>

        <body id="top">
            <main class="container">

                <header>
                    <div class="brand">
                        MSI SECURITY ANALYZER
                    </div>

                    <h1>MSI Security Analysis Report</h1>

                    <p>
                        Windows Installer Security Assessment
                    </p>

                    <div class="header-note">
                        Rule-based analysis |
                        Evidence-based assessment
                    </div>
                </header>

                <nav aria-label="보고서 목차">
                    <div class="nav-title">
                        TABLE OF CONTENTS
                    </div>

                    <div class="nav-links">
                        <a href="#summary">
                            01. Analysis Summary
                        </a>

                        <a href="#evidence">
                            02. Detailed Analysis
                        </a>

                        <a href="#limitations">
                            03. Analysis Limitations
                        </a>
                    </div>
                </nav>

                <section id="summary">
                    <div class="section-number">
                        01 / ANALYSIS SUMMARY
                    </div>

                    <h2>Analysis Summary</h2>

                    <p class="description">
                        분석 결과 및 주요 관측 정보
                    </p>

                    <pre>{{safeSummary}}</pre>

                    <a class="back-to-top" href="#top">
                        Back to top
                    </a>
                </section>

                <section id="evidence">
                    <div class="section-number">
                        02 / DETAILED ANALYSIS
                    </div>

                    <h2>Detailed Analysis</h2>

                    <p class="description">
                        분석 엔진에서 제공한 상세 결과 및 증거
                    </p>

                    <pre>{{safeEvidence}}</pre>

                    <a class="back-to-top" href="#top">
                        Back to top
                    </a>
                </section>

                <section id="limitations">
                    <div class="section-number">
                        03 / ANALYSIS LIMITATIONS
                    </div>

                    <h2>Analysis Limitations</h2>

                    <div class="boundary">
                        위험 지표의 관측은 비인가 권한상승 성공을
                        의미하지 않습니다.
                        분석 결과는 수집된 증거 및 적용된
                        분석 규칙의 범위에 한정됩니다.
                    </div>

                    <pre>{{safeLimitations}}</pre>

                    <a class="back-to-top" href="#top">
                        Back to top
                    </a>
                </section>

                <footer>
                    MSI Security Analyzer |
                    Security Assessment Report
                </footer>

            </main>
        </body>
        </html>
        """;

        File.WriteAllText(
            savePath,
            html,
            new UTF8Encoding(true));
    }
    
    // 기본 분석 한계와 실제 분석 중 확인된 제한 사항 결합

    // 핵심 보고서와 상세 보고서를 분리하여 HTML로 저장
        // AI 핵심 요약을 먼저 보여주고 상세 증거를 별도 영역에 보존
    public static void ExportSplitHtml(
        string savePath,
        string coreReport,
        string detailedReport,
        string aiReport = "",
        string analysisLimitations = "")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(savePath);
        ArgumentNullException.ThrowIfNull(coreReport);
        ArgumentNullException.ThrowIfNull(detailedReport);

        // 모든 분석 데이터를 HTML 문맥에 맞게 인코딩
        string safeCore = WebUtility.HtmlEncode(coreReport);
        string safeDetail = WebUtility.HtmlEncode(detailedReport);

        string safeAi = WebUtility.HtmlEncode(
            string.IsNullOrWhiteSpace(aiReport)
                ? "AI 보조 분석 결과가 제공되지 않았습니다."
                : aiReport);

        string safeLimitations = WebUtility.HtmlEncode(
            GetLimitations(analysisLimitations));

        string html = $$"""
        <!DOCTYPE html>
        <html lang="ko">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta http-equiv="Content-Security-Policy"
                  content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
            <title>MSI Security Analysis Report</title>

            <style>
                * { box-sizing: border-box; }

                body {
                    margin: 0;
                    padding: 32px 20px;
                    background: #f1f5f9;
                    color: #1e293b;
                    font-family: 'Malgun Gothic', 'Segoe UI', Arial, sans-serif;
                    font-size: 14px;
                    line-height: 1.7;
                }

                .container {
                    max-width: 1100px;
                    margin: auto;
                }

                header {
                    background: #0f172a;
                    color: white;
                    padding: 34px;
                    border-radius: 14px;
                    border-top: 5px solid #2563eb;
                    margin-bottom: 22px;
                }

                .brand {
                    color: #93c5fd;
                    font-size: 12px;
                    font-weight: bold;
                    letter-spacing: 2px;
                }

                header h1 {
                    margin: 12px 0 6px;
                    font-size: 28px;
                }

                header p {
                    color: #cbd5e1;
                    margin: 0;
                }

                nav, section {
                    background: white;
                    border: 1px solid #e2e8f0;
                    border-radius: 12px;
                    padding: 25px;
                    margin-bottom: 20px;
                }

                nav a {
                    color: #1d4ed8;
                    margin-right: 18px;
                    text-decoration: none;
                    font-weight: 600;
                }

                nav a:hover { text-decoration: underline; }

                h2 {
                    font-size: 19px;
                    color: #0f172a;
                    margin: 0 0 18px;
                    padding-bottom: 12px;
                    border-bottom: 1px solid #e2e8f0;
                }

                .ai {
                    border: 1px solid #ddd6fe;
                    border-top: 4px solid #7c3aed;
                    background: #ffffff;
                }

                .ai-label {
                    display: inline-block;
                    padding: 4px 10px;
                    border-radius: 20px;
                    background: #f3e8ff;
                    color: #6b21a8;
                    font-size: 11px;
                    font-weight: bold;
                    margin-bottom: 12px;
                }

                .boundary {
                    background: #f5f3ff;
                    border-left: 4px solid #7c3aed;
                    padding: 13px 16px;
                    margin-bottom: 18px;
                    border-radius: 5px;
                    color: #4c1d95;
                }

                .core { border-left: 4px solid #2563eb; }
                .detail { border-left: 4px solid #64748b; }

                .limitations {
                    border-left: 4px solid #94a3b8;
                    background: #f8fafc;
                }

                pre {
                    white-space: pre-wrap;
                    overflow-wrap: anywhere;
                    font-family: Consolas, 'Malgun Gothic', monospace;
                    font-size: 13px;
                    line-height: 1.75;
                    background: #f8fafc;
                    border: 1px solid #e2e8f0;
                    border-radius: 8px;
                    padding: 20px;
                    margin: 0;
                }

                .ai pre {
                    background: #fcfaff;
                    border-color: #ede9fe;
                }

                footer {
                    text-align: center;
                    color: #64748b;
                    padding: 20px;
                    font-size: 12px;
                }

                @media(max-width:640px) {
                    body { padding: 12px; }
                    header, section, nav { padding: 18px; }
                    header h1 { font-size: 22px; }
                    pre { padding: 12px; }
                    nav a {
                        display: inline-block;
                        margin: 4px 10px 4px 0;
                    }
                }

                @media print {
                    body { background: white; padding: 0; }
                    nav { display: none; }
                    section { break-inside: avoid; }
                    pre { background: white; }
                }
            </style>
        </head>

        <body>
        <main class="container">

            <header>
                <div class="brand">MSI SECURITY ANALYZER</div>
                <h1>MSI Security Analysis Report</h1>
                <p>Evidence-based Security Assessment</p>
            </header>

            <nav aria-label="보고서 목차">
                <strong>REPORT NAVIGATION</strong>
                <p>
                    <a href="#ai">AI 핵심 요약</a>
                    <a href="#core">핵심 분석 결과</a>
                    <a href="#detail">상세 증거</a>
                    <a href="#limitations">분석 한계</a>
                </p>
            </nav>

            <section id="ai" class="ai">
                <div class="ai-label">AI ASSISTED SUMMARY</div>
                <h2>01. AI 핵심 보안 분석</h2>

                <div class="boundary">
                    AI는 분석 결과의 요약과 설명만 담당합니다.
                    위험 등급과 검증 상태는 기존 규칙 기반 분석 결과를 따릅니다.
                </div>

                <pre>{{safeAi}}</pre>
            </section>

            <section id="core" class="core">
                <h2>02. 핵심 분석 결과</h2>
                <pre>{{safeCore}}</pre>
            </section>

            <section id="detail" class="detail">
                <h2>03. 상세 분석 및 증거</h2>
                <pre>{{safeDetail}}</pre>
            </section>

            <section id="limitations" class="limitations">
                <h2>04. 분석 한계 및 검증 범위</h2>
                <pre>{{safeLimitations}}</pre>
            </section>

            <footer>
                MSI Security Analyzer | Security Assessment Report
                <br>
                AI explanations are advisory and do not alter rule-based verdicts.
            </footer>

        </main>
        </body>
        </html>
        """;

        string? directory = Path.GetDirectoryName(savePath);

        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        File.WriteAllText(
            savePath,
            html,
            new UTF8Encoding(true));
    }
    private static string GetLimitations(
        string analysisLimitations)
    {
        var output = new StringBuilder();

        output.AppendLine(
            "1. 본 보고서는 지정된 분석 범위의 보안 점검 결과입니다.");

        output.AppendLine(
            "2. POTENTIAL은 잠재적 위험을 의미하며 취약점 확정을 의미하지 않습니다.");

        output.AppendLine(
            "3. 실제 접근 검사는 현재 실행 사용자 기준으로 수행됩니다.");

        output.AppendLine(
            "4. 파일 삭제 및 교체 가능성은 별도로 검증하지 않았습니다.");

        output.AppendLine(
            "5. 과거 관리자 승인 설치에서의 SYSTEM 실행은 비인가 권한상승 성공을 의미하지 않습니다.");

        output.AppendLine(
            "6. 위험 미탐지는 해당 MSI의 전체 보안 안전성을 보장하지 않습니다.");

        if (!string.IsNullOrWhiteSpace(analysisLimitations))
        {
            output.AppendLine();
            output.AppendLine(
                "[실제 분석에서 확인된 제한 사항]");

            output.AppendLine(analysisLimitations);
        }

        return output.ToString();
    }

}
