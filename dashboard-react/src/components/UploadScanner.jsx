import React from 'react';
import AttackTable from './AttackTable';

const UploadScanner = ({ uploadStats }) => {

    const totalBlocked = uploadStats.total_blocked || 0;
    const breakdown = uploadStats.breakdown || [];
    const recent = uploadStats.recent || [];

    let extCount = 0, sigCount = 0, kwCount = 0;
    breakdown.forEach(row => {
        const reason = (row.pattern_matched || '').toLowerCase();
        if (reason.startsWith('dangerous file extension')) extCount += row.count;
        else if (reason.startsWith('dangerous file content')) sigCount += row.count;
        else if (reason.startsWith('dangerous filename keyword')) kwCount += row.count;
    });

    return (
        <>
            <h2>📤 File Upload Scanner</h2>

            <div className="upload-stats-grid">
                <div className="upload-stat-card">
                    <span className="upload-stat-label">Total Blocked Uploads</span>
                    <span className="upload-stat-value">{totalBlocked}</span>
                </div>
                <div className="upload-stat-card">
                    <span className="upload-stat-label">Dangerous Extensions Blocked</span>
                    <span className="upload-stat-value">{extCount || '—'}</span>
                </div>
                <div className="upload-stat-card">
                    <span className="upload-stat-label">Signature Matches</span>
                    <span className="upload-stat-value">{sigCount || '—'}</span>
                </div>
                <div className="upload-stat-card">
                    <span className="upload-stat-label">Keyword Matches</span>
                    <span className="upload-stat-value">{kwCount || '—'}</span>
                </div>
            </div>

            <div style={{ marginTop: '24px' }}>
                <AttackTable title="Recent Upload Attacks" type="upload" attacks={recent} emoji="" />
            </div>

            <h3 style={{ marginTop: '24px' }}>Top Detection Patterns</h3>
            <table id="uploadBreakdownTable">
                <thead>
                    <tr>
                        <th>Detection Reason</th>
                        <th>Count</th>
                    </tr>
                </thead>
                <tbody>
                    {(!breakdown || breakdown.length === 0) ? (
                        <tr><td colSpan="2" className="empty-row">No data</td></tr>
                    ) : (
                        breakdown.map((row, idx) => (
                            <tr key={idx}>
                                <td>{row.pattern_matched}</td>
                                <td>{row.count}</td>
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
        </>
    );
};

export default UploadScanner;
