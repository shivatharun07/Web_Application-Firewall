import React from 'react';

const DashboardCard = ({ title, value }) => {
    return (
        <div className="card">
            <h3>{title}</h3>
            <p>{value !== undefined && value !== null ? value : 'Loading...'}</p>
        </div>
    );
};

const DashboardCards = ({ stats, status }) => {
    return (
        <div className="cards">
            <DashboardCard title="Total Attacks" value={stats.total_attacks || 0} />
            <DashboardCard title="SQL Injection" value={stats["SQL Injection"] || 0} />
            <DashboardCard title="WAF Status" value={status.status} />
            <DashboardCard title="Redis" value={status.redis_connected !== undefined ? (status.redis_connected ? "Connected" : "Disconnected") : undefined} />
            <DashboardCard title="Whitelisted IPs" value={stats.whitelistCount} />
            <DashboardCard title="Blocked Countries" value={stats.blockedCountriesCount} />
            <DashboardCard title="Custom Rules" value={stats.customRulesCount} />
            <DashboardCard title="Blocked Uploads" value={stats.blockedUploadsCount} />
            <DashboardCard title="Blocked Bots" value={stats["Bot Detection"] || 0} />
            <DashboardCard title="Blocked SSRF" value={stats["SSRF Detection"] || 0} />
            <DashboardCard title="Blocked JWT" value={stats["JWT Security"] || 0} />
            <DashboardCard title="Blocked API Keys" value={stats["API Key Detection"] || 0} />
            <DashboardCard title="Blocked XXE" value={stats["XXE Detection"] || 0} />
            <DashboardCard title="Blocked Honeypot" value={stats["Honeypot Detection"] || 0} />
        </div>
    );
};

export default DashboardCards;
