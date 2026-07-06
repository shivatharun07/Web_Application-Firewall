import React from 'react';
import BaseChart from './BaseChart';

const BotChart = ({ data }) => {
    return (
        <BaseChart 
            title="Bot Detection Stats" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ 
                    label: "Bot Detections", 
                    data: data.values,
                    backgroundColor: 'rgba(155, 89, 182, 0.75)'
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

export default BotChart;
