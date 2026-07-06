import React from 'react';
import BaseChart from './BaseChart';

const APIKeyChart = ({ data }) => {
    return (
        <BaseChart 
            title="API Key Detection Stats" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ 
                    label: "API Key Detections", 
                    data: data.values,
                    backgroundColor: 'rgba(39, 174, 96, 0.75)'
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

export default APIKeyChart;
