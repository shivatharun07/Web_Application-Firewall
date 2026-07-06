import React from 'react';
import BaseChart from './BaseChart';

const AttackBarChart = ({ data }) => {
    return (
        <BaseChart 
            title="Attack Counts" 
            type="bar" 
            data={{ 
                labels: data.labels, 
                datasets: [{ label: "Attack Count", data: data.values }] 
            }} 
        />
    );
};

export default AttackBarChart;
