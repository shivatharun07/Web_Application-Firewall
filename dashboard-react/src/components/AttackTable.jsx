import React from 'react';

const AttackTable = ({ title, emoji, attacks, type }) => {
    // Determine if this is the main attack table or a specific type (XXE, API Key, etc)
    const isMainTable = type === "main";

    return (
        <>
            <h2>{emoji} {title}</h2>
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        {isMainTable && <th>Attack Type</th>}
                        <th>IP</th>
                        <th>Method</th>
                        {isMainTable ? <th>Detector</th> : <th>Path</th>}
                        {isMainTable ? <th>Severity</th> : <th>Detection Reason</th>}
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody>
                    {(!attacks || attacks.length === 0) ? (
                        <tr>
                            <td colSpan={isMainTable ? 7 : 6} className="empty-row">
                                No attacks recorded
                            </td>
                        </tr>
                    ) : (
                        attacks.map(attack => {
                            let severity = "LOW";
                            if (
                                attack.attack_type === "SQL Injection" ||
                                attack.attack_type === "Path Traversal" ||
                                attack.attack_type === "Command Injection" ||
                                attack.attack_type === "Geo-IP Filter"
                            ) {
                                severity = "HIGH";
                            } else if (attack.attack_type === "Cross-Site Scripting") {
                                severity = "MEDIUM";
                            }

                            return (
                                <tr key={attack.id}>
                                    <td>{attack.id}</td>
                                    {isMainTable && <td>{attack.attack_type}</td>}
                                    <td>{attack.client_ip}</td>
                                    <td>{attack.method}</td>
                                    {isMainTable ? <td>{attack.detector}</td> : <td>{attack.request_path}</td>}
                                    {isMainTable ? (
                                        <td><span className={`severity ${severity.toLowerCase()}`}>{severity}</span></td>
                                    ) : (
                                        <td><span className="upload-reason">{attack.pattern_matched || ''}</span></td>
                                    )}
                                    <td>{attack.timestamp}</td>
                                </tr>
                            );
                        })
                    )}
                </tbody>
            </table>
        </>
    );
};

export default AttackTable;
