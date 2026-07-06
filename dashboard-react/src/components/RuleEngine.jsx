import React, { useState } from 'react';
import api from '../services/api';

const RuleEngine = ({ rules, showMessage, loadData }) => {
    const [name, setName] = useState('');
    const [pattern, setPattern] = useState('');
    const [action, setAction] = useState('block');

    const addRule = async () => {
        const trimmedName = name.trim();
        const trimmedPattern = pattern.trim();

        if (!trimmedName) { showMessage('Please enter a rule name.', 'error'); return; }
        if (!trimmedPattern) { showMessage('Please enter a regex pattern.', 'error'); return; }

        try { new RegExp(trimmedPattern); }
        catch (e) { showMessage(`Invalid regex: ${e.message}`, 'error'); return; }

        try {
            const response = await api.post('/waf/rules/add', { 
                name: trimmedName, 
                pattern: trimmedPattern, 
                action 
            });
            if (response.data.status === 'success') {
                showMessage(`✅ Rule "${trimmedName}" added.`, 'success');
                setName('');
                setPattern('');
                loadData();
            } else {
                showMessage(`❌ ${response.data.message}`, 'error');
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    const deleteRule = async (id) => {
        try {
            const response = await api.delete(`/waf/rules/delete/${id}`);
            if (response.data.status === 'success') {
                showMessage('✅ Rule deleted.', 'success');
                loadData();
            } else {
                showMessage(`❌ ${response.data.message}`, 'error');
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    const enableRule = async (id) => {
        try {
            const response = await api.post(`/waf/rules/enable/${id}`);
            if (response.data.status === 'success') {
                showMessage('✅ Rule enabled.', 'success');
                loadData();
            } else {
                showMessage(`❌ ${response.data.message}`, 'error');
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    const disableRule = async (id) => {
        try {
            const response = await api.post(`/waf/rules/disable/${id}`);
            if (response.data.status === 'success') {
                showMessage('✅ Rule disabled.', 'success');
                loadData();
            } else {
                showMessage(`❌ ${response.data.message}`, 'error');
            }
        } catch (error) {
            showMessage(`❌ Error: ${error.message}`, "error");
        }
    };

    return (
        <>
            <h2>⚙️ Custom Rule Engine</h2>

            <div className="rule-form">
                <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Rule name (e.g. Block Admin Path)"
                />
                <input
                    type="text"
                    value={pattern}
                    onChange={(e) => setPattern(e.target.value)}
                    placeholder="Regex pattern (e.g. /admin|/config)"
                    className="rule-pattern-input"
                />
                <select value={action} onChange={(e) => setAction(e.target.value)}>
                    <option value="block">Block</option>
                    <option value="log">Log Only</option>
                </select>
                <button onClick={addRule}>Add Rule</button>
            </div>

            <table id="rulesTable">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Pattern</th>
                        <th>Action</th>
                        <th>Status</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    {(!rules || rules.length === 0) ? (
                        <tr><td colSpan="5" className="empty-row">No custom rules defined</td></tr>
                    ) : (
                        rules.map(rule => (
                            <tr key={rule.id}>
                                <td>{rule.name}</td>
                                <td><code className="rule-pattern">{rule.pattern}</code></td>
                                <td><span className={`rule-action ${rule.action}`}>{rule.action.toUpperCase()}</span></td>
                                <td>
                                    <span className={`status-badge ${rule.enabled ? 'rule-enabled' : 'rule-disabled'}`}>
                                        {rule.enabled ? 'Enabled' : 'Disabled'}
                                    </span>
                                </td>
                                <td className="rule-actions-cell">
                                    {rule.enabled ? (
                                        <button className="rule-disable-btn" onClick={() => disableRule(rule.id)}>Disable</button>
                                    ) : (
                                        <button className="rule-enable-btn" onClick={() => enableRule(rule.id)}>Enable</button>
                                    )}
                                    <button className="rule-delete-btn" onClick={() => deleteRule(rule.id)}>Delete</button>
                                </td>
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
        </>
    );
};

export default RuleEngine;
