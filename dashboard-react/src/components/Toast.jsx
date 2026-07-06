import React from 'react';

const Toast = ({ message, type, visible }) => {
    if (!visible) return null;
    
    return (
        <div className={`waf-message ${type} ${visible ? '' : 'hidden'}`}>
            {message}
        </div>
    );
};

export default Toast;
