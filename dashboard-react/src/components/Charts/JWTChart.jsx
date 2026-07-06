import React from 'react';
import BaseChart from './BaseChart';

const JWTChart = ({ data }) => {
    return (
        <BaseChart 
            title="JWT Security Stats" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ 
                    label: "JWT Detections", 
                    data: data.values,
                    backgroundColor: 'rgba(52, 152, 219, 0.75)'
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

export default JWTChart;
