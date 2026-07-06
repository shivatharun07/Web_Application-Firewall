import React from 'react';
import BaseChart from './BaseChart';

const SSRFChart = ({ data }) => {
    return (
        <BaseChart 
            title="SSRF Detection Stats" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ 
                    label: "SSRF Detections", 
                    data: data.values,
                    backgroundColor: 'rgba(231, 76, 60, 0.75)'
                }] 
            }}
            options={{
                indexAxis: 'y',
                plugins: { legend: { display: false } },
                scales: { x: { beginAtZero: true } }
            }} 
        />
    );
};

export default SSRFChart;
