import React, { useState } from 'react';
import api from '../services/api';

const Whitelist = ({ ips, showMessage, loadData }) => {
    const [ipInput, setIpInput] = useState('');

    const isValidIP = (ip) => {
        const IP_REGEX = /^(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)(\.(25[0-5]|2[0-4]\d|1\d{2}|[1-9]\d|\d)){3}$/;
        return IP_REGEX.test(ip.trim());
    };

    const addToWhitelist = async () => {
        const ip = ipInput.trim();
        if (!ip) { showMessage("Please enter an IP address.", "error"); return; }
        if (!isValidIP(ip)) { showMessage(`"${ip}" is not a valid IP address.`, "error"); return; }

        try {
            const response = await api.post('/waf/whitelist/add', { ip });
            if (response.data.status === "success") {
                showMessage(`✅ ${ip} added to whitelist.`, "success");
                setIpInput('');
                loadData();
            } else {
                showMessage(`❌ Failed to add ${ip}.`, "error");
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    const removeFromWhitelist = async (ip) => {
        try {
            const response = await api.post('/waf/whitelist/remove', { ip });
            if (response.data.status === "success") {
                showMessage(`✅ ${ip} removed from whitelist.`, "success");
                loadData();
            } else {
                showMessage(`❌ Failed to remove ${ip}.`, "error");
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    return (
        <>
            <h2>🔒 Whitelist Management</h2>

            <div className="whitelist-form">
                <input
                    type="text"
                    value={ipInput}
                    onChange={(e) => setIpInput(e.target.value)}
                    placeholder="Enter IP address (e.g. 192.168.1.1)"
                />
                <button onClick={addToWhitelist}>Add to Whitelist</button>
            </div>

            <table id="whitelistTable">
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Status</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    {(!ips || ips.length === 0) ? (
                        <tr><td colSpan="3" className="empty-row">No whitelisted IPs</td></tr>
                    ) : (
                        ips.map(ip => (
                            <tr key={ip}>
                                <td>{ip}</td>
                                <td><span className="status-badge whitelisted">Whitelisted</span></td>
                                <td><button className="remove-btn" onClick={() => removeFromWhitelist(ip)}>Remove</button></td>
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
        </>
    );
};

export default Whitelist;
