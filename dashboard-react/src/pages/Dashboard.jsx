import React, { useState, useEffect } from 'react';
import api from '../services/api';
import Toast from '../components/Toast';
import DashboardCards from '../components/DashboardCards';
import AttackTable from '../components/AttackTable';
import AttackPieChart from '../components/Charts/AttackPieChart';
import AttackBarChart from '../components/Charts/AttackBarChart';
import GeoChart from '../components/Charts/GeoChart';
import BotChart from '../components/Charts/BotChart';
import SSRFChart from '../components/Charts/SSRFChart';
import JWTChart from '../components/Charts/JWTChart';
import APIKeyChart from '../components/Charts/APIKeyChart';
import XXEChart from '../components/Charts/XXEChart';
import HoneypotChart from '../components/Charts/HoneypotChart';
import Whitelist from '../components/Whitelist';
import BlockedIPs from '../components/BlockedIPs';
import CountryManager, { countryName } from '../components/CountryManager';
import RuleEngine from '../components/RuleEngine';
import UploadScanner from '../components/UploadScanner';
import Sidebar from '../components/Sidebar';
import TopNavbar from '../components/TopNavbar';

const Dashboard = () => {
    const [status, setStatus] = useState({});
    const [stats, setStats] = useState({});
    const [attacks, setAttacks] = useState([]);
    const [countries, setCountries] = useState([]);
    const [whitelistIps, setWhitelistIps] = useState([]);
    const [blockedIps, setBlockedIps] = useState([]);
    const [rules, setRules] = useState([]);
    const [uploadStats, setUploadStats] = useState({});
    const [botStats, setBotStats] = useState({});
    const [ssrfStats, setSsrfStats] = useState({});
    const [jwtStats, setJwtStats] = useState({});
    const [apikeyStats, setApikeyStats] = useState({});
    const [xxeStats, setXxeStats] = useState({});
    const [honeypotStats, setHoneypotStats] = useState({});

    const [toast, setToast] = useState({ message: '', type: 'success', visible: false });
    const [lastUpdated, setLastUpdated] = useState(null);
    const [isSidebarOpen, setIsSidebarOpen] = useState(false);

    const showMessage = (message, type = 'success') => {
        setToast({ message, type, visible: true });
        setTimeout(() => setToast(prev => ({ ...prev, visible: false })), 3500);
    };

    const fetchData = async () => {
        try {
            // Fetch status
            const statusRes = await api.get('/waf/status');
            setStatus(statusRes.data);

            // Fetch stats
            const statsRes = await api.get('/waf/stats');
            const newStats = statsRes.data.stats || {};
            setStats(prev => ({ ...prev, ...newStats }));

            // Fetch attacks
            const attacksRes = await api.get('/waf/attacks');
            setAttacks(attacksRes.data.attacks || []);

            // Fetch countries
            const countriesRes = await api.get('/waf/countries');
            setCountries(countriesRes.data.countries || []);

            // Fetch whitelist
            const whitelistRes = await api.get('/waf/whitelist');
            const wIps = whitelistRes.data.ips || [];
            setWhitelistIps(wIps);
            setStats(prev => ({ ...prev, whitelistCount: wIps.length }));

            // Fetch blocked IPs
            const blockedIpsRes = await api.get('/waf/ipban/status');
            const bIps = blockedIpsRes.data.blocked_ips || [];
            setBlockedIps(bIps);

            // Fetch rules
            const rulesRes = await api.get('/waf/rules');
            const newRules = rulesRes.data.rules || [];
            setRules(newRules);
            setStats(prev => ({ ...prev, customRulesCount: newRules.length }));

            // Fetch upload stats
            const uploadRes = await api.get('/waf/upload_scanner/stats');
            if (uploadRes.data.status === 'success') {
                const d = uploadRes.data.data;
                setUploadStats(d);
                setStats(prev => ({ ...prev, blockedUploadsCount: d.total_blocked || 0 }));
            }

            // Fetch specific module stats
            const fetchModuleStats = async (endpoint, setter) => {
                const res = await api.get(endpoint);
                if (res.data.status === 'success') {
                    setter(res.data.data);
                }
            };

            await Promise.all([
                fetchModuleStats('/waf/bot/stats', setBotStats),
                fetchModuleStats('/waf/ssrf/stats', setSsrfStats),
                fetchModuleStats('/waf/jwt/stats', setJwtStats),
                fetchModuleStats('/waf/apikey/stats', setApikeyStats),
                fetchModuleStats('/waf/xxe/stats', setXxeStats),
                fetchModuleStats('/waf/honeypot/stats', setHoneypotStats)
            ]);

            setLastUpdated(new Date());

        } catch (error) {
            console.error("Error fetching data:", error);
        }
    };

    useEffect(() => {
        fetchData();
        const timer = setInterval(fetchData, 3000);
        return () => clearInterval(timer);
    }, []);

    // Prepare chart data for main attack charts
    const attackChartLabels = [];
    const attackChartValues = [];
    Object.keys(stats).forEach(key => {
        if (key !== "total_attacks" && key !== "Blocked IP" && !key.includes("Count")) {
            attackChartLabels.push(key);
            attackChartValues.push(stats[key]);
        }
    });

    const formatChartData = (dataObj) => {
        const breakdown = dataObj.breakdown || [];
        return {
            labels: breakdown.map(r => r.pattern_matched || 'Unknown'),
            values: breakdown.map(r => r.count)
        };
    };

    const exportCSV = () => {
        window.open(`${api.defaults.baseURL}/waf/export`, "_blank");
    };

    return (
        <div className="app-layout">
            <Sidebar isOpen={isSidebarOpen} toggleSidebar={() => setIsSidebarOpen(!isSidebarOpen)} />
            
            <div className="main-content">
                <TopNavbar 
                    status={status} 
                    lastUpdated={lastUpdated} 
                    onRefresh={fetchData} 
                    toggleSidebar={() => setIsSidebarOpen(!isSidebarOpen)} 
                />

                <div className="dashboard-container">
                    <Toast {...toast} />
                    
                    <section id="dashboard" className="dashboard-section">
                        <h2>Dashboard Overview</h2>
                        <DashboardCards stats={stats} status={status} />
                    </section>

                    <section id="analytics" className="dashboard-section">
                        <h2>Analytics & Charts</h2>
                        <div className="charts-container">
                            <div className="card">
                                <h3>Blocked IPs</h3>
                                <p id="blockedIps">{blockedIps.length}</p>
                            </div>

                            <AttackPieChart data={{ labels: attackChartLabels, values: attackChartValues }} />
                            <AttackBarChart data={{ labels: attackChartLabels, values: attackChartValues }} />
                            
                            {countries.length > 0 && (
                                <GeoChart data={{ 
                                    labels: countries.map(c => `${c} – ${countryName(c)}`), 
                                    values: countries.map(() => 1) 
                                }} />
                            )}
                            
                            {botStats.breakdown?.length > 0 && <BotChart data={formatChartData(botStats)} />}
                            {ssrfStats.breakdown?.length > 0 && <SSRFChart data={formatChartData(ssrfStats)} />}
                            {jwtStats.breakdown?.length > 0 && <JWTChart data={formatChartData(jwtStats)} />}
                            {apikeyStats.breakdown?.length > 0 && <APIKeyChart data={formatChartData(apikeyStats)} />}
                            {xxeStats.breakdown?.length > 0 && <XXEChart data={formatChartData(xxeStats)} />}
                            {honeypotStats.breakdown?.length > 0 && <HoneypotChart data={formatChartData(honeypotStats)} />}
                        </div>
                    </section>

                    <section id="recent-attacks" className="dashboard-section">
                        <AttackTable emoji="📄" title="Recent XXE Attacks" type="xxe" attacks={xxeStats.recent} />
                        <AttackTable emoji="🗝️" title="Recent API Key Leaks" type="apikey" attacks={apikeyStats.recent} />
                        <AttackTable emoji="🔑" title="Recent JWT Attacks" type="jwt" attacks={jwtStats.recent} />
                        <AttackTable emoji="🛡️" title="Recent SSRF Attacks" type="ssrf" attacks={ssrfStats.recent} />
                        <AttackTable emoji="🤖" title="Recent Bot Attacks" type="bot" attacks={botStats.recent} />
                        <AttackTable title="Recent Attacks" type="main" attacks={attacks} emoji="🚨" />
                    </section>

                    <section id="blocked-ips" className="dashboard-section">
                        <BlockedIPs ips={blockedIps} showMessage={showMessage} loadData={fetchData} />
                    </section>

                    <section id="whitelist" className="dashboard-section">
                        <Whitelist ips={whitelistIps} showMessage={showMessage} loadData={fetchData} />
                    </section>

                    <section id="country-management" className="dashboard-section">
                        <CountryManager countries={countries} showMessage={showMessage} loadData={fetchData} />
                    </section>

                    <section id="custom-rules" className="dashboard-section">
                        <RuleEngine rules={rules} showMessage={showMessage} loadData={fetchData} />
                    </section>

                    <section id="upload-scanner" className="dashboard-section">
                        <UploadScanner uploadStats={uploadStats} />
                    </section>

                    <section id="honeypot" className="dashboard-section">
                        <h2>🍯 Honeypot Configuration</h2>
                        <AttackTable emoji="🍯" title="Recent Honeypot Attacks" type="honeypot" attacks={honeypotStats.recent} />
                    </section>

                    <section id="reports" className="dashboard-section">
                        <h2>📄 Security Reports</h2>
                        <div className="card empty-state-card">
                            <p className="empty-state-text">Generate comprehensive CSV reports of all logged WAF activity.</p>
                            <button onClick={exportCSV} className="primary-btn" style={{marginTop: '1rem'}}>Export Security Report (CSV)</button>
                        </div>
                    </section>

                    <section id="settings" className="dashboard-section">
                        <h2>⚡ System Settings</h2>
                        <div className="card empty-state-card">
                            <p className="empty-state-text">System-level WAF settings (Rate Limiting thresholds, Backend Target URIs) are managed in `config.yaml`.</p>
                        </div>
                    </section>
                    
                </div>
            </div>
        </div>
    );
};

export default Dashboard;
