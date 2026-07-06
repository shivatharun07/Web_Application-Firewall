import React from 'react';

const TopNavbar = ({ status, lastUpdated, onRefresh, toggleSidebar }) => {
    return (
        <header className="top-navbar">
            <div className="navbar-left">
                <button className="mobile-menu-btn" onClick={toggleSidebar}>
                    ☰
                </button>
                <h1 className="navbar-title">🛡️ Reverse Proxy WAF Dashboard</h1>
            </div>
            
            <div className="navbar-right">
                <div className="status-indicator">
                    <span className={`status-dot ${status?.status === 'Running' ? 'online' : 'offline'}`}></span>
                    <span className="status-text">{status?.status || 'Loading...'}</span>
                </div>
                
                <div className="last-updated">
                    Updated: {lastUpdated ? lastUpdated.toLocaleTimeString() : '--:--:--'}
                </div>
                
                <button className="refresh-btn" onClick={onRefresh} title="Force Refresh">
                    🔄
                </button>
                
                {/* Theme Toggle Placeholder */}
                <button className="theme-toggle-btn" title="Toggle Theme">
                    🌓
                </button>
            </div>
        </header>
    );
};

export default TopNavbar;
