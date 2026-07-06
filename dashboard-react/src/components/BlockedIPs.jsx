import React from 'react';
import api from '../services/api';

const BlockedIPs = ({ ips, showMessage, loadData }) => {

    const unblockIP = async (ip) => {
        try {
            const response = await api.post('/waf/ipban/unblock', { ip });
            if (response.data.status === "success") {
                showMessage(`✅ ${ip} has been unblocked.`, "success");
                loadData();
            } else {
                showMessage(`❌ Failed to unblock ${ip}: ${response.data.message}`, "error");
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    return (
        <>
            <h2>🚫 Blocked IP Management</h2>

            <table id="blockedIPTable">
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Status</th>
                        <th>Remaining TTL</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    {(!ips || ips.length === 0) ? (
                        <tr><td colSpan="4" className="empty-row">No blocked IPs</td></tr>
                    ) : (
                        ips.map(item => (
                            <tr key={item.ip}>
                                <td>{item.ip}</td>
                                <td><span className="status-badge blocked">Temporary</span></td>
                                <td>{item.ttl}s</td>
                                <td><button className="unblock-btn" onClick={() => unblockIP(item.ip)}>Unblock</button></td>
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
        </>
    );
};

export default BlockedIPs;
