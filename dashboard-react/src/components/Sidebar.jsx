import React, { useEffect, useState } from 'react';

const MENU_ITEMS = [
    { id: 'dashboard', icon: '🏠', label: 'Dashboard' },
    { id: 'analytics', icon: '📊', label: 'Analytics' },
    { id: 'recent-attacks', icon: '🚨', label: 'Recent Attacks' },
    { id: 'blocked-ips', icon: '🛡', label: 'Blocked IPs' },
    { id: 'whitelist', icon: '🔒', label: 'Whitelist' },
    { id: 'country-management', icon: '🌍', label: 'Country Management' },
    { id: 'custom-rules', icon: '⚙️', label: 'Custom Rules' },
    { id: 'upload-scanner', icon: '📁', label: 'File Upload Scanner' },
    { id: 'honeypot', icon: '🍯', label: 'Honeypot' },
    { id: 'reports', icon: '📄', label: 'Reports' },
    { id: 'settings', icon: '⚡', label: 'Settings' }
];

const Sidebar = ({ isOpen, toggleSidebar }) => {
    const [activeSection, setActiveSection] = useState('dashboard');

    useEffect(() => {
        const handleScroll = () => {
            const sections = MENU_ITEMS.map(item => document.getElementById(item.id));
            const scrollPosition = window.scrollY + 100; // Offset for navbar

            for (let i = sections.length - 1; i >= 0; i--) {
                const section = sections[i];
                if (section && section.offsetTop <= scrollPosition) {
                    setActiveSection(section.id);
                    break;
                }
            }
        };

        window.addEventListener('scroll', handleScroll);
        return () => window.removeEventListener('scroll', handleScroll);
    }, []);

    const scrollToSection = (id) => {
        const element = document.getElementById(id);
        if (element) {
            const y = element.getBoundingClientRect().top + window.scrollY - 80; // offset for sticky nav
            window.scrollTo({ top: y, behavior: 'smooth' });
            setActiveSection(id);
            if (window.innerWidth <= 768) {
                toggleSidebar();
            }
        }
    };

    return (
        <>
            <div className={`sidebar-overlay ${isOpen ? 'open' : ''}`} onClick={toggleSidebar}></div>
            <aside className={`sidebar ${isOpen ? 'open' : ''}`}>
                <div className="sidebar-header">
                    <h2>WAF Admin</h2>
                </div>
                <nav className="sidebar-nav">
                    <ul>
                        {MENU_ITEMS.map(item => (
                            <li key={item.id}>
                                <button 
                                    className={`nav-btn ${activeSection === item.id ? 'active' : ''}`}
                                    onClick={() => scrollToSection(item.id)}
                                >
                                    <span className="nav-icon">{item.icon}</span>
                                    <span className="nav-label">{item.label}</span>
                                </button>
                            </li>
                        ))}
                    </ul>
                </nav>
            </aside>
        </>
    );
};

export default Sidebar;
