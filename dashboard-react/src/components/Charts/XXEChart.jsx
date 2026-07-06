import React from 'react';
import BaseChart from './BaseChart';

const XXEChart = ({ data }) => {
    return (
        <BaseChart 
            title="XXE Detection Stats" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ 
                    label: "XXE Detections", 
                    data: data.values,
                    backgroundColor: 'rgba(230, 126, 34, 0.75)'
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

export default XXEChart;
